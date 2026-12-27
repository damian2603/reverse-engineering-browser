# Build Brave na Windows w CircleCI (darmowy plan)

Status: pierwszy probe (2026-12-27) przeszedł, ale pokazał tylko
**51,4 GiB wolnego z 200 GiB** — obraz CircleCI zjada 148,5 GiB.
Node na obrazie to v26 bez corepacka, VS to BuildTools 18.11.
Dlatego job builda najpierw usuwa bezpieczny balast obrazu
(Android SDK, Docker, SQL Server, Miniconda, Go/Ruby/Java, CLI
chmur, .NET SDK, cache; VS zostaje), instaluje Node 24 LTS +
corepack i dopiero potem sprawdza bramkę dysku **≥100 GiB po
cleanupie** (pierwszy cleanup dał tylko 53→74,7 GiB, więc cleanup jest
agresywny: duplikat VS z Program Files 25,5 GiB, Android, Microsoft
SDKs, VS 14.0; bez DISM, który palił ~12 minut za nic). Repozerwowe 150 GiB
z `bootstrap-brave.sh` to konserwatywna rezerwa na maszynę
deweloperską; checkout `--no-history` + component build
`symbol_level=0` potrzebuje realnie ~70–100 GiB. Probe raportuje
teraz największych konsumentów dysku, więc kolejny probe pokaże,
co dokładnie zajmuje obraz. Plan ogólny: [windows-brave-build-plan.md](windows-brave-build-plan.md).

## Dlaczego CircleCI

GitHub Actions `windows-latest` ma 14 GB dysku, a checkout+build Brave
potrzebuje ~150 GiB. CircleCI Free daje 30 000 kredytów miesięcznie, a
klasa `windows.medium` (największa Windows na Free) ma 4 vCPU, 16 GB RAM
i **200 GB dysku**. Windows medium kosztuje 40 kredytów/minutę, czyli
30 000 kredytów to ~750 minut miesięcznie. Pełny build szacujemy na
3–6 godzin (180–360 minut), więc darmowy limit starcza na mniej więcej
2–4 pełne buildy miesięcznie. Nic nie płacisz, dopóki nie dokupisz
kredytów; po wyczerpaniu limitu joby po prostu nie wystartują do
następnego okresu rozliczeniowego.

Config (`.circleci/config.yml`) ma jeden workflow: probe → approval
hold → build. Odpalasz go ręcznie (Trigger Pipeline) albo pushem taga;
build rusza dopiero po Twoim **Approve** na holdzie, więc kredyty na
pełny build nie pójdą bez Twojej decyzji. (Parametry pipeline'a
`run_brave_probe`/`run_brave_build` zostały usunięte: kompilator tego
projektu odrzucał je błędem „Config does not take a pipeline parameter
named run_brave_probe”, mimo deklaracji zgodnej z dokumentacją 2.1.)

## Co kliknąć — pierwszy raz (podpięcie repo)

1. Zaloguj się na https://app.circleci.com (konto już masz, plan FREE,
   30 000 kredytów).
2. Na ekranie **Organization Home** kliknij **Create a project**
   (albo **Get Started**).
3. Wybierz połączenie z **GitHub** i autoryzuj CircleCI, jeśli zapyta.
   Wskaż repozytorium **`damian2603/reverse-engineering-browser`**.
4. Gdy CircleCI zapyta o config: wybierz opcję, że config już istnieje
   w repo (**Use existing config** / „I already have a config.yml”),
   bo `.circleci/config.yml` jest już na branchu `windows-port-jaga`.
   Nie wybieraj generowania przykładowego configa — nadpisałby nasz.
   **Nigdy nie wybieraj „Use an existing GitHub Actions workflow”**,
   nawet ze ścieżką `.circleci/config.yml`: projekt wejdzie w tryb
   zgodności z GitHub Actions (workflow nazwie się `gha`), który działa
   tylko na Linuksie i nasz natywny config Windows wykona jako puste
   kroki (probe „Success” w 3 s na Machine/Large). Jeśli projekt już
   tak powstał: **Project Settings → Project Setup → ołówek przy
   pipeline'ie → odznacz checkbox „GitHub Actions workflow file”**,
   ścieżka `.circleci/config.yml`, **Save**, potem Trigger Pipeline
   od nowa. Prawidłowy probe pokazuje executor Windows
   (`windows.medium`) i krok **Environment report** z dyskiem C:.
5. Jeśli zapyta o branch do pierwszego pipeline'a, wybierz
   **`windows-port-jaga`**.
6. Trigger projektu ustaw na **Tag pushes**, żeby zwykłe pushe nie
   odpalały pipeline'a.

## Co kliknąć — probe (najpierw to, kilka minut)

Probe sprawdza środowisko bez pobierania Brave: dysk, wersje
git/node/python, Visual Studio, piny i rozmiary stosów patchy.

1. Wejdź w projekt `reverse-engineering-browser` → zakładka
   **Pipelines**.
2. Kliknij **Trigger Pipeline** (zwykle w prawym górnym rogu).
3. Wybierz branch **`windows-port-jaga`**.
4. Nie dodawaj żadnych parametrów (jeśli UI podpowiada stare
   `run_brave_probe`/`run_brave_build`, usuń te wiersze koszem).
5. Kliknij **Run pipeline**. Wystartuje job probe, a po nim pipeline
   zatrzyma się na holdzie — nie aprobuj go, jeśli chcesz tylko probe.
6. Otwórz job **brave-probe** i przeczytaj krok **Environment report**:
   wolne miejsce na C: (probe przed cleanupem, ~51 GiB to norma
   tego obrazu), Node na obrazie może być v26 — build instaluje 24,
   Visual Studio 2022 wykryte przez vswhere, piny wypisane bez błędu.
7. Jeśli probe jest zielony, środowisko nadaje się do builda. Jeśli
   czerwony, wyślij mi log kroku, który padł — nie odpalaj builda.

## Co kliknąć — pełny build (godziny)

1. **Pipelines → Trigger Pipeline**, branch **`windows-port-jaga`**,
   bez parametrów (workflow i tak zaczyna od joba probe).
3. Po zielonym probe pipeline zatrzyma się na jobie
   **hold-for-build** — to celowy bezpiecznik przed wydaniem kredytów.
   Kliknij ten job i **Approve**, żeby ruszył właściwy build.
   Jeśli nie klikniesz, nic się nie buduje i kredyty nie lecą.
4. Job **brave-build** robi kolejno: raport środowiska z wymogiem
   cleanup obrazu + Node 24, bramkę ≥100 GiB, bootstrap
   przypiętego brave-core i `pnpm run init`
   (pobiera Chromium+V8, to może trwać długo), sync patchy i overlayu
   przez `scripts/brave_sync.py --apply`, `gn gen out\Component_x64`,
   build przez autoninja i paczkę ZIP.
5. Kroki init i build wypisują heartbeat co minutę, żeby CircleCI nie
   ubił ich za brak outputu.

## Gdzie są artefakty i kredyty

- Po zielonym buildzie otwórz job **brave-build** → zakładka
  **Artifacts**: `brave-windows-component.zip` (brave.exe + DLL/pak/
  locales z component builda, niepodpisane) oraz logi
  `logs/brave-init.log` i `logs/brave-build.log`.
- Zużycie kredytów: **Organization Home → Plan** (pasek CREDIT USAGE)
  albo **Insights**. Po każdym buildzie sprawdź, ile zeszło — to
  kalibruje, ile buildów miesięcznie realnie się mieści.
- Artefakty też zużywają darmowe storage (2 GB w planie Free); ZIP
  component builda może mieć kilkaset MB, więc nie trzymaj wielu
  starych buildów bez potrzeby.

## Ryzyka i niewiadome

- **Limit czasu pojedynczego joba na Free nie jest potwierdzony.**
  Jeśli istnieje i jest krótszy niż init+build, job zostanie ubity w
  trakcie i trzeba będzie dzielić build na etapy (osobny job init z
  workspace/cache albo krótszy zakres). Pierwszy build to zweryfikuje.
- Obraz `windows-server-2022-gui:current` może mieć nowszy Visual
  Studio niż v143 oczekiwany przez przypięte Chromium 157; probe
  raportuje wersję VS, build pokaże, czy toolchain to akceptuje.
- Node na obrazie może nie być z linii 24.16+; wtedy init odmówi
  startu z czytelnym komunikatem i trzeba dodać instalację Node 24
  w configu.
- Patche pisane na macOS mogą nie wejść na checkout Windows (CRLF
  wyłączone przez `core.autocrlf=false`, ale case-sensitivity systemu
  plików to osobne ryzyko). Sync jest wznawialny: rerun kontynuuje od
  zaaplikowanego prefiksu stosu.
- Target autoninja `brave` i katalog `out\Component_x64` są przyjęte
  z planu Windows; jeśli Brave nazywa je inaczej, gn/build powie to
  wprost w logu i poprawimy config.
- ZIP jest niepodpisany: SmartScreen/Defender będą ostrzegać na innej
  maszynie. Podpisywanie to osobna decyzja dystrybucyjna.
