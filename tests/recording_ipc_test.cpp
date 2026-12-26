// The recorder's control connection, end to end in one process: a Recorder
// served over local IPC (a Unix-domain socket on POSIX, a named pipe on
// Windows), a RecorderClient that announces a process and is granted rings
// over it -- descriptors by SCM_RIGHTS on POSIX, handles duplicated into
// this process on Windows -- producers that write through the granted
// rings, and a finished recording the verifier finds whole. The transport
// and hardening tests cover the recorder as a separate process on POSIX;
// this is the portable proof that a grant crosses the connection and the
// words land, which Windows CI runs.
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <set>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include "reb/local_ipc.hpp"
#include "reb/recorder.hpp"
#include "reb/recording_ipc.hpp"
#include "reb/recording_verify.hpp"
#include "recording_process_support.hpp"

namespace {

using namespace reb::recording;
using namespace reb::recording::test;

constexpr std::uint64_t kOwner = 7;

// Serves one authenticated connection until the client closes it, as
// services/recorder does, without the signal and parent machinery.
void ServeConnection(const int raw, Recorder& recorder) {
  std::set<std::uint64_t> owners;
  for (;;) {
    RecorderRequest request;
    bool closed = false;
    std::string error;
    if (!ReceiveRequest(raw, request, closed, error)) {
      Check(closed, "the connection ends by the client closing it: " + error);
      break;
    }
    RecorderReply reply;
    std::vector<int> descriptors;
    switch (request.kind) {
      case RecorderRequestKind::kGrant: {
        std::vector<GrantedRing> granted;
        reply.status =
            recorder.Grant(request.owner, request.main_rings, request.worker_rings, granted);
        owners.insert(request.owner);
        for (const GrantedRing& ring : granted) {
          reply.rings[reply.ring_count].stream_number = ring.stream_number;
          reply.rings[reply.ring_count].capacity_words = ring.capacity_words;
          reply.rings[reply.ring_count].role = ring.role;
          ++reply.ring_count;
          descriptors.push_back(ring.descriptor);
        }
        break;
      }
      case RecorderRequestKind::kRelease:
        recorder.Release(request.owner, request.unused == 1);
        owners.erase(request.owner);
        continue;  // a release is not answered
      case RecorderRequestKind::kAnnounce:
        reply.status = recorder.Announce(request.owner, request.process_id);
        if (reply.status == RecorderStatus::kOk) {
          owners.insert(request.owner);
        }
        break;
      case RecorderRequestKind::kStatus: {
        const RecorderCounters counters = recorder.Counters();
        reply.counters[0] = counters.rings_granted;
        reply.counters[1] = counters.rings_claimed;
        reply.counters[2] = counters.streams_sealed;
        reply.counters[3] = counters.disk_full ? 1 : 0;
        reply.counters[4] = counters.ending ? 1 : 0;
        break;
      }
      default:
        reply.status = RecorderStatus::kInvalid;
        break;
    }
    const bool sent = SendReply(raw, reply, descriptors, error);
    for (const int descriptor : descriptors) {
      detail::CloseFile(descriptor);
    }
    Check(sent, "the reply is sent: " + error);
    if (!sent) {
      break;
    }
  }
  for (const std::uint64_t owner : owners) {
    recorder.Release(owner, false);
  }
  reb::CloseLocalIpc(raw);
}

// Writes a whole stream into a granted ring and ends it, as a page thread
// does: claim, model items, stream_end, ended state.
std::uint64_t ProduceInto(const ReceivedRing& granted,
                          const std::uint64_t seed,
                          const std::uint64_t items) {
  MappedRing ring;
  Check(ring.Map(granted.descriptor), "the producer maps its granted ring");
  Check(RingProducer::TryClaim(ring.view, detail::CurrentProcessId(), 1, kThreadMain),
        "the producer claims its ring");
  RingProducer producer;
  producer.Start(ring.view, WaitPolicy{});
  ModelRecorder<RingProducer> model(producer);
  model.Begin();
  Rng rng(seed);
  for (std::uint64_t index = 0; index < items; ++index) {
    ApplyItem(model, rng, index);
  }
  const std::uint64_t end_words[] = {0};
  model.AppendRecord(0x08, 1, end_words, 1);
  model.End();
  producer.SetDiscarded(model.discarded());
  producer.MarkEnded();
  Check(producer.gave_up() == GaveUpReason::kNone, "the producer never gave up");
  return model.position();
}

}  // namespace

int main() {
  const TempDirectory root("recording-ipc");
  const std::string recording = root.path() + "/recording";
  const std::string socket_path = root.path() + "/recorder.sock";
  const std::string token_path = root.path() + "/token";

  RecorderOptions options;
  options.directory = recording;
  options.session_id = kSessionId;
  options.main_ring_words = 4096;
  options.worker_ring_words = 4096;
  options.disk_reserve_bytes = 1;
  options.end_grace_ms = 2000;
  Recorder recorder(options);
  std::string error;
  Check(recorder.Start(error), "the recorder starts: " + error);

  // One recorder at a time over a recording, on every platform: the
  // folder lock (flock on POSIX, LockFileEx on Windows) refuses a second
  // recorder with the same words, and the first keeps holding it. The
  // transport test covers the lock as a separate process on POSIX; this
  // is the portable half Windows CI runs.
  {
    Recorder second(options);
    std::string second_error;
    Check(!second.Start(second_error) &&
              second_error.find("another recorder") != std::string::npos,
          "a second recorder over the same folder does not start: " + second_error);
  }

  reb::LocalIpcToken token{};
  Check(reb::LoadOrCreateLocalIpcToken(token_path, token, error),
        "the session token is made: " + error);
  const int listener = reb::ListenOnLocalSocket(socket_path, error);
  Check(listener >= 0, "the recorder listens: " + error);
  if (listener < 0) {
    return 1;
  }

  std::atomic<bool> served{false};
  std::thread server([&] {
    std::string accept_error;
    const int raw = reb::AcceptLocalIpc(listener, accept_error);
    Check(raw >= 0, "the connection is accepted: " + accept_error);
    if (raw < 0) {
      return;
    }
    // Read the hello before the peer proof: on Windows the proof
    // impersonates the pipe client, which races the client's first write
    // if it runs before that write is consumed (the services order it
    // the same way).
    reb::LocalIpcHello hello;
    std::string hello_error;
    Check(reb::ReadExact(raw, std::as_writable_bytes(std::span(&hello, 1)), hello_error),
          "the hello is read: " + hello_error);
    Check(hello.magic == reb::kLocalIpcMagic && hello.session_id == kSessionId &&
              reb::ConstantTimeTokenEquals(hello.token, token),
          "the hello carries the session and token");
    Check(reb::LocalIpcPeerIsCurrentUser(raw), "the peer is the current user");
    const std::uint32_t peer_pid = reb::LocalIpcPeerProcessId(raw);
    Check(peer_pid == 0 || peer_pid == detail::CurrentProcessId(),
          "the peer process is this one, where the platform names it");
    ServeConnection(raw, recorder);
    served.store(true);
  });

  std::uint64_t words = 0;
  {
    RecorderClient client;
    if (!client.Connect(socket_path, token_path, kSessionId, error)) {
      // The server thread is blocked in AcceptLocalIpc with no timeout and
      // closing the listener does not reliably wake it; fail the test
      // instead of hanging until the ctest timeout.
      Check(false, "the client connects: " + error);
      std::cerr << "aborting: connect failed, server thread would hang\n";
      std::quick_exit(1);
    }
    RecorderStatus status = RecorderStatus::kIoError;
    Check(client.Announce(kOwner, detail::CurrentProcessId(), status, error) &&
              status == RecorderStatus::kOk,
          "the process is announced: " + error);
    std::vector<ReceivedRing> rings;
    Check(client.Grant(kOwner, 1, 1, status, rings, error) && status == RecorderStatus::kOk &&
              rings.size() == 2,
          "two rings are granted over the connection: " + error);
    if (rings.size() == 2) {
      Check(rings[0].descriptor >= 0 && rings[1].descriptor >= 0 &&
                rings[0].ring.capacity_words == 4096 && rings[1].ring.capacity_words == 4096,
            "the granted rings carry usable descriptors");
      words += ProduceInto(rings[0], 11, 3000);
      words += ProduceInto(rings[1], 12, 500);
      detail::CloseFile(rings[0].descriptor);
      detail::CloseFile(rings[1].descriptor);
    }
    RecorderReply reply;
    Check(client.Status(reply, error) && reply.counters[0] == 2,
          "the status counts the granted rings: " + error);
    Check(client.Release(kOwner, error), "the process is released: " + error);
  }  // the client closes; the server thread ends the connection
  server.join();
  Check(served.load(), "the connection was served to its end");
  reb::CloseLocalIpc(listener);
  std::error_code ignored;
  std::filesystem::remove(socket_path, ignored);

  const RecorderResult result = recorder.Finish();
  Check(result.closed, "the recording closes");
  Check(result.streams == 2, "both streams are in the manifest");
  Check(result.words == words, "every produced word is stored: " + std::to_string(result.words) +
                                   " of " + std::to_string(words));
  Check(result.incomplete.empty(), "nothing is incomplete");
  for (const std::string& reason : result.incomplete) {
    std::cerr << "incomplete: " << reason << '\n';
  }

  const VerifyReport report = VerifyRecording(recording);
  Check(report.complete(), "the verifier finds the recording whole\n" + FormatReport(report));

  if (failures != 0) {
    std::cerr << failures << " recording IPC checks failed\n";
    return 1;
  }
  std::cout << "recording IPC checks passed\n";
  return 0;
}
