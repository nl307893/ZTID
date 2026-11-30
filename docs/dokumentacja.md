# Dokumentacja Techniczna

## 1. Cel i zakres

### Cel aplikacji:
Celem aplikacji jest dodanie szybkiej i sprawnej możliwości kontaktu między klientem zgłaszającym awarię/usterkę, a pracownikiem/serwistanem. Aplikacja umożliwia dodawanie zgłoszeń po stronie użytkownika, natomiast pracownik ma możliwość odpowiadania na nie/

| Warstwa | Technologia | Rola |
| --- | --- | --- |
| Backend | Flask (REST API), SQLAlchemy, Alembic | Logika biznesowa, uwierzytelnianie, dostęp do danych |
| Frontend | React, TypeScript, Vite, Axios | Widoki klienta i technika, sesja w przeglądarce |
| Baza danych | PostgreSQL | Dane aplikacji, identyfikatory UUID |
| Tożsamość | JWT, hasła (Argon2 / bcrypt), TOTP, WebAuthn (klucze bezpieczeństwa i passkeys), Google OAuth 2.0 / OpenID Connect | Logowanie; drugi składnik (TOTP lub WebAuthn) i logowanie przez Google są opcjonalne |
| Biblioteki tożsamości | `argon2-cffi`, `pyotp`, `py_webauthn`, `authlib`, `google-auth`, `Flask-Limiter` | Hasła, TOTP, WebAuthn, OAuth/OIDC, limity żądań |

### Role w systemie

| Rola | Główne możliwości |
| --- | --- |
| `client` | Rejestracja, logowanie (także przez Google), zarządzanie profilem i metodami MFA (TOTP, klucze WebAuthn, kody odzyskiwania), tworzenie zgłoszeń, podgląd własnych zgłoszeń, edycja i usuwanie zgłoszeń w statusie `new` bez technika, komentarze |
| `technician` | Logowanie, zarządzanie profilem i metodami MFA, przeglądanie i przypisywanie zgłoszeń, zmiana statusu, kategorii i priorytetu, komentarze, historia statusów |

Logowanie przez Google jest dostępne wyłącznie dla kont o roli `client`. W chwili obecnej tworzenie `technician` jest tylko przez dodanie odpowiedniego wpisu do bazy danych.

## 2. Architektura

Frontend komunikuje się z API przez Axios. Zalogowane żądania zawierają token JWT w nagłówku `Authorization: Bearer`. Backend weryfikuje token i rolę, a następnie obsługuje żądanie przez warstwę API, SQLAlchemy i PostgreSQL. Integracja z Google jest opcjonalna i wymaga skonfigurowania poświadczeń. W przypadku logowania kontem google używane są ciasteczka do zweryfikowania z jakiej przeglądarki jest połączenie

Uwierzytelnianie WebAuthn dzieli się między backend i przeglądarkę. Backend (jako *Relying Party*) generuje opcje i challenge oraz weryfikuje odpowiedź, a frontend przekazuje opcje do API przeglądarki. Klucz prywatny nigdy nie opuszcza authenticatora (klucza sprzętowego lub telefonu).

![Diagram 1](./diagram1.png)

### Główne komponenty

| Komponent | Odpowiedzialność |
| --- | --- |
| `frontend/src/` | Widoki klienta i technika, zarządzanie sesją w przeglądarce oraz klient API |
| `app/api/auth.py` | Rejestracja, logowanie, MFA (TOTP, WebAuthn, kody odzyskiwania), zarządzanie kluczami WebAuthn, Google OAuth, odświeżanie i unieważnianie tokenów, polecenie `flask auth cleanup` |
| `app/api/Client/` | Profil użytkownika i operacje klienta na własnych zgłoszeniach |
| `app/api/Technician/` | Operacje technika na zgłoszeniach |
| `app/auth/` | Hasła, JWT, dekoratory uwierzytelniające i narzędzia MFA |
| `app/models/` | Modele SQLAlchemy (w tym `webauthn.py`) i wartości wyliczeniowe |
| `app/database.py` | Sesje SQLAlchemy oraz uruchamianie migracji |
| `db/migrations/` | Wersjonowanie schematu (Alembic) |

## 3. Przypadki użycia

Główne przypadki użycia i granicę systemu. Funkcje Google OAuth oraz MFA są opcjonalne z perspektywy użytkownika.

| Aktor | Przypadki użycia |
| --- | --- |
| Klient | Rejestracja, logowanie, logowanie przez Google, potwierdzenie MFA (TOTP, klucz WebAuthn lub kod odzyskiwania), konfiguracja MFA, zarządzanie kluczami WebAuthn (lista, zmiana nazwy, usunięcie), profil, przeglądanie własnych zgłoszeń, tworzenie / edycja / usuwanie zgłoszeń, komentarze |
| Technik | Logowanie, potwierdzenie MFA, konfiguracja MFA i zarządzanie kluczami, profil, przeglądanie i przypisywanie zgłoszeń, zmiana statusu / kategorii / priorytetu, komentarze, historia statusów |
| Google Identity | Uwierzytelnienie w przepływie „Zaloguj przez Google” |
| Urządzenie uwierzytelniające | Klucz bezpieczeństwa lub passkey: tworzy parę kluczy i podpisuje challenge w procesie WebAuthn |

Potwierdzenie MFA rozszerza (`<<extend>>`) logowanie hasłem oraz logowanie przez Google — tylko wtedy, gdy użytkownik ma włączony co najmniej jeden drugi składnik (TOTP lub klucz WebAuthn).

![Diagram 2](./diagram2.png)
## 4. Algorytmy
Sekwencja logowania:
![Diagram 3](./diagram3.png)
### 4.1 Logowanie hasłem i MFA

1. API normalizuje/sanityzuje adres e-mail (usuwa spacje brzegowe, zamienia na małe litery) i wyszukuje konto. Wartości o niepoprawnym typie (np. nie tekst) są traktowane jak błędne dane logowania.
2. Weryfikuje hasło. Błędne dane zwracają ogólny błąd `401`, bez rozróżniania nieistniejącego konta od nieprawidłowego hasła.
3. Jeśli zapis hasła wymaga aktualizacji (inny algorytm lub słabsze parametry), hasło jest ponownie haszowane przy udanym logowaniu.
4. Gdy konto nie ma drugiego składnika, API wystawia access token JWT i refresh token. Gdy ma co najmniej jeden (TOTP lub klucz WebAuthn), wydaje krótkotrwałe wyzwanie MFA wraz z listą dostępnych metod (`methods`: `totp`, `webauthn`) zamiast tokenów.
5. Użytkownik potwierdza wyzwanie jedną z metod:
   - **TOTP** albo **kod odzyskiwania** — `POST /api/auth/login/mfa` (ten sam endpoint, API sprawdza najpierw TOTP, potem kod odzyskiwania),
   - **klucz WebAuthn** — `POST /api/auth/login/mfa/webauthn/options`, a następnie `POST /api/auth/login/mfa/webauthn` (szczegóły w 4.6).
6. Po poprawnym potwierdzeniu wyzwanie zostaje zużyte, a API wystawia parę tokenów.

**Wyzwanie MFA**

| Parametr | Wartość |
| --- | --- |
| Identyfikacja | Hash wyzwania (sam klient zna wartość jawną) |
| Ważność | Konfigurowalna (`MFA_CHALLENGE_MINUTES`), domyślnie 5 minut |
| Limit prób | 5 prób; każda próba TOTP, kodu odzyskiwania lub asercji WebAuthn zwiększa licznik. Po przekroczeniu wyzwanie jest blokowane (`423`) |
| Zużycie | Pomyślne użycie zużywa wyzwanie |
| Dostępne metody | Pole `methods` w odpowiedzi `POST /api/auth/login` (`totp`, `webauthn`); kody odzyskiwania są zawsze przyjmowane przez `/login/mfa` |

**Hasła**

| Zagadnienie | Zasada |
| --- | --- |
| Haszowanie | Argon2 (`argon2-cffi`, profil RFC 9106 low-memory) |
| Zgodność wsteczna | W trakcie prac nad projektem przeniesiono hashowane z bcrypt na Argon|
| Minimalna długość | 15 znaków bez MFA, 8 znaków z MFA |
| Lista zakazanych haseł | Wartości z lokalnej listy są odrzucane |

### 4.2 Access i refresh tokeny

|  | Access token | Refresh token |
| --- | --- | --- |
| Format | JWT podpisany HS256 | Losowa, nieprzezroczysta wartość |
| Zawartość | `sub` (id użytkownika), rola, typ tokena, czas wystawienia i wygaśnięcia | Brak — to wyłącznie identyfikator |
| Domyślny czas życia | 15 minut | 30 dni |
| W bazie | Nie jest przechowywany | Tylko SHA-256, data wygaśnięcia i data unieważnienia |

- **Odświeżenie** wymaga ważnego, nieunieważnionego refresh tokena. Backend unieważnia stary token, tworzy nowy i zwraca nową parę tokenów (rotacja).
- **Wylogowanie** unieważnia przekazany refresh token.
- **Wyłączenie TOTP**, **usunięcie klucza WebAuthn** oraz **wykorzystanie kodu odzyskiwania** unieważniają wszystkie refresh tokeny użytkownika.
- **Frontend** automatycznie próbuje odświeżyć token po `401`, współdzieli równoległe próby odświeżenia, a po niepowodzeniu usuwa tokeny z pamięci przeglądarki.


### 4.3 Logowanie Google

1. Backend tworzy losowe `state` i `nonce`, przechowuje ich hashe z terminem ważności (10 minut) i przekierowuje użytkownika do Google.
2. Callback sprawdza `state` (musi istnieć, nie być zużyty ani wygasły) i wymienia kod OAuth na tokeny w kanale backend–Google.
3. Backend weryfikuje token ID (podpis, wystawcę, odbiorcę, ważność) oraz `nonce` i wymaga potwierdzonego adresu e-mail (`email_verified`).
4. Konto jest łączone po identyfikatorze Google (`sub`) lub, w drugiej kolejności, po adresie e-mail. Konta o roli innej niż `client` są odrzucane. Nowy użytkownik jest tworzony bez hasła.
5. Backend wydaje jednorazowy kod wymiany o krótkim czasie życia i przekierowuje na frontend (`/oauth/callback?code=...`).
6. Frontend wymienia ten kod na tokeny przez `POST /api/auth/google/exchange`. Tokeny nigdy nie występują w adresie URL.

Jeśli konto ma włączony drugi składnik, również logowanie Google przechodzi przez wyzwanie MFA (4.1).

### 4.4 TOTP — konfiguracja i weryfikacja

**Konfiguracja**

1. `POST /api/auth/mfa/totp/setup` — API losuje sekret (Base32, 160 bitów), szyfruje go i zapisuje jako jeszcze nieaktywny, a następnie zwraca sekret i adres `otpauth://` do wyświetlenia jako kod QR. Jeśli konto ma już inny drugi składnik (np. klucz WebAuthn), wymagane jest ponowne uwierzytelnienie: hasło lub kod.
2. Użytkownik dodaje konto w aplikacji uwierzytelniającej i przepisuje bieżący kod.
3. `POST /api/auth/mfa/totp/confirm` — API weryfikuje kod. Po sukcesie ustawia `totp_enabled`, zapisuje numer użytego kroku czasowego (`totp_last_used_step`) i — jeśli TOTP jest pierwszym drugim składnikiem — generuje kody odzyskiwania, zwracane jednorazowo.

**Weryfikacja przy logowaniu**

1. API odszyfrowuje sekret i oblicza kody dla kroków poprzedniego, bieżącego i następnego (tolerancja rozbieżności zegarów).
2. Kod jest akceptowany tylko wtedy, gdy numer dopasowanego kroku jest **większy** niż `totp_last_used_step`. Zapis nowej wartości jest atomowym `UPDATE ... WHERE totp_last_used_step IS NULL OR totp_last_used_step < :krok`, więc ten sam kod nie może zostać użyty dwa razy, także przy równoległych żądaniach.
3. Jeśli kod TOTP nie pasuje, API sprawdza, czy podana wartość jest kodem odzyskiwania.

**Wyłączenie**: `POST /api/auth/mfa/totp/disable` wymaga hasła albo kodu (TOTP lub odzyskiwania). Czyści sekret i `totp_last_used_step`, unieważnia refresh tokeny, a jeśli konto nie ma innego drugiego składnika — wyłącza MFA i usuwa kody odzyskiwania.

**Parametry TOTP**

| Parametr | Wartość |
| --- | --- |
| Algorytm | HMAC-SHA-1 (domyślny w `pyotp`, zgodny z RFC 6238 i popularnymi aplikacjami) |
| Długość kodu | 6 cyfr |
| Krok czasowy | 30 s |
| Okno akceptacji | Krok poprzedni, bieżący i następny |
| Sekret | 160 bitów (Base32), zaszyfrowany w bazie |
| Ochrona przed powtórzeniem | `totp_last_used_step`, atomowy zapis |

### 4.5 WebAuthn — rejestracja klucza

1. `POST /api/auth/mfa/webauthn/options` — wymaga zalogowania. Jeśli konto ma już jakiś drugi składnik, wymaga też hasła albo kodu (ponowne uwierzytelnienie). API sprawdza limit 10 kluczy na konto, generuje opcje rejestracji i losowy challenge, zapisuje go w `WEBAUTHN_CHALLENGES` z celem `register` i zwraca `webauthn_challenge_id` oraz opcje. Opcje zawierają m.in. identyfikator RP (`DOMAIN`), nazwę „Service desk”, identyfikator użytkownika (16 bajtów UUID) oraz listę już zarejestrowanych kluczy (`excludeCredentials`), aby nie dodać tego samego klucza dwa razy.
2. Przeglądarka wywołuje `navigator.credentials.create()`. Użytkownik potwierdza gestem na kluczu (dotknięcie, biometria lub PIN). Authenticator tworzy nową parę kluczy powiązaną z domeną.
3. `POST /api/auth/mfa/webauthn` — body: `webauthn_challenge_id`, `credential` i opcjonalnie `name`. API atomowo zużywa challenge (cel `register`, ważność, właściciel), a potem weryfikuje odpowiedź: zgodność challenge, origin (`FRONTEND_URL`), identyfikator RP, flagi i strukturę danych authenticatora.
4. API zapisuje klucz publiczny i metadane (identyfikator, licznik podpisów, AAGUID, transporty, typ urządzenia, informację o kopii zapasowej, nazwę). Jeśli to pierwszy drugi składnik, włącza MFA (`mfa_enabled_at`) i generuje kody odzyskiwania zwracane jednorazowo.


### 4.6 WebAuthn — logowanie drugim składnikiem

1. Po poprawnym haśle API zwraca `mfa_required`, `challenge_id` i `methods`, w których jest `webauthn`.
2. `POST /api/auth/login/mfa/webauthn/options` z `challenge_id` — API sprawdza wyzwanie MFA oraz to, że użytkownik ma co najmniej jeden klucz (inaczej `400`). Buduje listę dozwolonych kluczy (`allowCredentials`) wyłącznie z kluczy tego użytkownika, generuje challenge z celem `authenticate` **powiązany z tym wyzwaniem MFA** i zwraca go. Nowe opcje zastępują poprzednie dla tego samego wyzwania.
3. Przeglądarka wywołuje `navigator.credentials.get()`. Authenticator podpisuje dane (w tym challenge i identyfikator RP) kluczem prywatnym.
4. `POST /api/auth/login/mfa/webauthn` — body: `challenge_id`, `webauthn_challenge_id`, `credential`. API zwiększa licznik prób wyzwania MFA i atomowo zużywa challenge (cel `authenticate`, powiązanie z wyzwaniem MFA). Następnie odnajduje klucz użytkownika i weryfikuje podpis kluczem publicznym z bazy, origin, identyfikator RP i licznik podpisów.
5. API aktualizuje licznik podpisów, `last_used` i flagi kopii zapasowej, zużywa wyzwanie MFA i wystawia tokeny.


**Parametry WebAuthn**

| Parametr | Wartość |
| --- | --- |
| Identyfikator RP (`rp_id`) | `DOMAIN` (sama domena, bez schematu i portu) |
| Dozwolony origin | `FRONTEND_URL` (dokładny origin przeglądarki) |
| Typ authenticatora | `cross-platform` (klucze sprzętowe oraz telefon przez transport *hybrid*) |
| Klucz wykrywalny (*resident key*) | Niewymagany (`discouraged`) |
| Weryfikacja użytkownika (*user verification*) | Niewymagana (`discouraged`), ta sama wartość w opcjach i w weryfikacji |
| Atestacja | Brak (`none`) — producent klucza nie jest weryfikowany |
| Ważność challenge | Jak wyzwanie MFA (`MFA_CHALLENGE_MINUTES`) |
| Limity | Maks. 10 kluczy na konto, maks. 5 aktywnych challenge'ów na użytkownika i cel |

### 4.7 Zarządzanie metodami MFA i kodami odzyskiwania

**Klucze WebAuthn**

| Operacja | Endpoint | Wymagania |
| --- | --- | --- |
| Lista kluczy | `GET /api/auth/mfa/webauthn` | Zalogowany użytkownik |
| Zmiana nazwy | `PATCH /api/auth/mfa/webauthn/<id>` | Zalogowany użytkownik; nazwa do 64 znaków |
| Usunięcie | `DELETE /api/auth/mfa/webauthn/<id>` | Hasło albo kod (TOTP lub odzyskiwania) w body |

`<id>` to identyfikator klucza zakodowany w base64url. Usunięcie klucza unieważnia wszystkie refresh tokeny użytkownika. Jeśli był to ostatni drugi składnik, MFA zostaje wyłączone, a kody odzyskiwania usunięte.

**Kody odzyskiwania**

- Generowane razem z pierwszym drugim składnikiem (TOTP albo klucz WebAuthn) i zwracane tylko raz. W bazie są przechowywane wyłącznie hashe.
- Każdy kod jest jednorazowy. Można go użyć w `POST /api/auth/login/mfa` także na koncie, które ma tylko klucz WebAuthn.
- Użycie kodu unieważnia wszystkie refresh tokeny użytkownika.
- Kody są usuwane, gdy konto traci ostatni drugi składnik.

**Sprzątanie**: polecenie `flask auth cleanup` (uruchamiane z crona, np. co kilkanaście minut) usuwa wygasłe challenge'e WebAuthn, wyzwania MFA oraz wpisy OAuth.

### 4.8 Obsługa zgłoszeń

1. Klient wysyła dane zgłoszenia; API sprawdza typy i dozwolone wartości oraz przypisuje `client_id` z tożsamości uwierzytelnionej tokenem.
2. Klient odczytuje tylko własne zgłoszenia. Modyfikowanie i usuwanie jest możliwe tylko dla zgłoszeń w statusie `new` bez przypisanego technika.
3. Technik odczytuje zgłoszenia i zmienia ich kategorię, priorytet, przypisanie lub status. Przydzielenie zgłoszenia samemu sobie zmienia status na `instatus`.
4. Zmiana statusu jest zapisywana w `ticket_history`. Blokada wiersza (`SELECT ... FOR UPDATE`) chroni współbieżne operacje modyfikujące zgłoszenie.
5. Komentarze są dostępne, dopóki zgłoszenie nie ma statusu `resolved`, `cancelled` ani `archived`.

**Statusy zgłoszeń**

| Status | Komentarze | Uwagi |
| --- | --- | --- |
| `new` | Tak | Klient może edytować i usuwać, o ile nie przypisano technika |
| `instatus` | Tak | Ustawiany m.in. po przypisaniu zgłoszenia przez technika samemu sobie |
| `resolved` | Nie | Zgłoszenie zamknięte |
| `cancelled` | Nie | Zgłoszenie anulowane |
| `archived` | Nie | Zgłoszenie zarchiwizowane |

> **Ograniczenie.** API ogranicza wartości do powyższego zbioru, ale technik może ustawić dowolny z nich. Historia przechowuje zmiany statusu, a nie wszystkie zmiany pól zgłoszenia.

## 5. Model danych

### Tabele

| Tabela | Przeznaczenie |
| --- | --- |
| `USERS` | Konta użytkowników: dane profilu, rola, hasło, TOTP (zaszyfrowany sekret, `totp_enabled`, `totp_last_used_step`), `mfa_enabled_at`, powiązanie z Google |
| `TICKETS` | Zgłoszenia: tytuł, opis, kategoria, priorytet, status, klient i opcjonalny technik |
| `COMMENTS` | Komentarze do zgłoszeń |
| `TICKET_HISTORY` | Historia zmian statusu wraz z autorem zmiany |
| `REFRESH_TOKENS` | Hashe refresh tokenów, ważność i unieważnienie |
| `MFA_CHALLENGES` | Krótkotrwałe wyzwania MFA, licznik prób, zużycie |
| `MFA_RECOVERY_CODES` | Hashe kodów odzyskiwania i znacznik użycia |
| `OAUTH_STATES` | Hashe `state` i `nonce` z przepływu Google |
| `OAUTH_EXCHANGE_CODES` | Jednorazowe kody wymiany dla frontendu (hashe) |
| `WEBAUTHN_CREDENTIALS` | Zarejestrowane klucze: klucz publiczny, licznik podpisów, nazwa, AAGUID, transporty, typ urządzenia, kopia zapasowa, daty rejestracji i ostatniego użycia |
| `WEBAUTHN_CHALLENGES` | Jednorazowe challenge'e WebAuthn z celem (`register` / `authenticate`), powiązaniem z wyzwaniem MFA i czasem utworzenia |
| `WEBAUTHN_KNOWN_AUTHENTICATORS` | Katalog AAGUID → przyjazna nazwa i ikona modelu klucza |
| `METADATA` | Singleton (`id = 1`): metadane synchronizacji katalogu authenticatorów (data ostatniego sprawdzenia, numer wersji) |

### Pola związane z uwierzytelnianiem w `USERS`

| Pole | Opis |
| --- | --- |
| `password_hash` | Hash hasła; `NULL` dla kont utworzonych wyłącznie przez Google |
| `totp_secret_encrypted` | Sekret TOTP zaszyfrowany kluczem z `TOTP_ENCRYPTION_KEY`; ustawiony już na etapie konfiguracji, ale nieaktywny do potwierdzenia |
| `totp_enabled` | `true` po potwierdzeniu TOTP |
| `totp_last_used_step` | Numer ostatnio przyjętego 30-sekundowego kroku TOTP (ochrona przed powtórzeniem kodu) |
| `mfa_enabled_at` | Moment włączenia pierwszego drugiego składnika; `NULL`, gdy MFA jest wyłączone |
| `google_subject`, `auth_provider` | Powiązanie z Google; `auth_provider` ∈ `password`, `google`, `linked` |

Informacja „czy konto ma MFA” jest obliczana: TOTP włączone **lub** co najmniej jeden klucz w `WEBAUTHN_CREDENTIALS`. Nie jest to osobna kolumna.

### `WEBAUTHN_CREDENTIALS`

| Pole | Opis |
| --- | --- |
| `credential_id` | Klucz główny, identyfikator klucza nadany przez authenticator (bajty) |
| `user_id` | Właściciel (FK do `USERS`) |
| `credential_public_key` | Klucz publiczny w formacie COSE |
| `sign_count` | Licznik podpisów (wykrywanie sklonowanych kluczy) |
| `name` | Nazwa nadana przez użytkownika albo przyjazna nazwa z katalogu AAGUID |
| `aaguid` | Model authenticatora (FK do `WEBAUTHN_KNOWN_AUTHENTICATORS`) |
| `transports` | Tablica transportów (`usb`, `nfc`, `ble`, `hybrid`, `internal` itd.) |
| `device_type`, `backed_up` | Czy klucz może być synchronizowany (passkey) i czy kopia istnieje |
| `registered_at`, `last_used` | Daty rejestracji i ostatniego użycia |

### `WEBAUTHN_CHALLENGES`

| Pole | Opis |
| --- | --- |
| `challenge_id` | Klucz główny (UUID), przekazywany klientowi jako `webauthn_challenge_id` |
| `user_id` | Użytkownik, dla którego wystawiono challenge |
| `challenge` | Losowe bajty podpisywane przez authenticator |
| `purpose` | `register` albo `authenticate` (ograniczenie `CHECK`) |
| `mfa_challenge_id` | Powiązane wyzwanie MFA (FK, `ON DELETE CASCADE`); wymagane dla `authenticate`, zabronione dla `register` (ograniczenie `CHECK`) |
| `created_at` | Podstawa wyliczania wygaśnięcia |

Indeksy na `(user_id, purpose, created_at)` oraz `created_at` obsługują limit aktywnych challenge'ów i sprzątanie.

### Wartości wyliczeniowe

| Pole | Dozwolone wartości | Uwagi |
| --- | --- | --- |
| Rola | `client`, `technician` | ENUM w bazie |
| Kategoria | `hardware`, `software`, `network`, `access`, `other` | ENUM w bazie |
| Status | `new`, `instatus`, `resolved`, `cancelled`, `archived` | ENUM w bazie |
| Priorytet | `low`, `medium`, `high` | Tekst walidowany przez API; nie jest ENUM w bazie |
| Cel challenge'a WebAuthn | `register`, `authenticate` | Tekst z ograniczeniem `CHECK` |

### Zasady usuwania

- Usunięcie użytkownika usuwa jego zgłoszenia, tokeny oraz dane MFA (w tym klucze WebAuthn i ich challenge'e) i OAuth — o ile nie blokuje go istniejący wpis historii, który wskazuje go jako autora zmiany. Dla tabel WebAuthn wymaga to `ON DELETE CASCADE` na kluczu obcym `user_id` (patrz 8.10).
- Usunięcie wyzwania MFA usuwa powiązane challenge'e WebAuthn.
- Usunięcie zgłoszenia usuwa jego komentarze i historię statusów.

## 6. Struktura plików

```text
app/
  __init__.py                 Fabryka aplikacji Flask, konfiguracja i CORS
  database.py                 Połączenie, sesje i uruchamianie migracji
  extensions.py               Konfiguracja Flask-Limiter
  api/
    __init__.py               Rejestracja blueprintów i prefiksy endpointów
    auth.py                   Rejestracja, logowanie, MFA (TOTP, WebAuthn), OAuth,
                              tokeny, zarządzanie kluczami, polecenie `flask auth cleanup`
    health.py                 Endpoint kontrolny
    ticket_helpers.py         Funkcje pomocnicze i serializacja
    Client/
      tickets.py              API zgłoszeń klienta
      users.py                API profilu użytkownika
    Technician/
      tickets.py              API zgłoszeń technika
  auth/
    decorators.py             Wymaganie tokena i roli
    mfa.py                    Szyfrowanie sekretu TOTP i kody odzyskiwania
    password.py               Haszowanie i weryfikacja haseł
    password_policy.py        Minimalna długość i lista zablokowanych haseł
    service.py                JWT oraz cykl życia refresh tokenów
  models/                     Modele SQLAlchemy i enumy
    webauthn.py               Klucze, challenge'e i katalog authenticatorów WebAuthn
db/
  migrate.py                  Ręczne uruchamianie migracji
  seed.py                     Opcjonalne dane demonstracyjne
  migrations/
    env.py                    Konfiguracja Alembic
    versions/                 Migracje schematu bazy
frontend/
  src/
    api/                      Klient HTTP i funkcje API
    auth/                     Kontekst logowania, JWT i tokeny
    components/               Nawigacja, ochrona tras, komentarze
    pages/                    Widoki logowania, profilu i zgłoszeń
tests/                        Testy backendu, API, bazy i zabezpieczeń
docker-compose.yml            Usługa PostgreSQL
run.py                        Punkt uruchomienia backendu
start.ps1                     Skrypt uruchomieniowy dla Windows
```

## 7. Protokoły i standardy — opis działania

### 7.1 Przegląd standardów

| Mechanizm | Standardy | Rola w systemie |
| --- | --- | --- | 
| SSO i federacja tożsamości | OAuth 2.0 (RFC 6749), Bearer Token (RFC 6750), OpenID Connect Core 1.0 | Logowanie przez Google | 
| TOTP | RFC 6238 (TOTP), RFC 4226 (HOTP)| Drugi składnik | 
| WebAuthn | W3C Web Authentication Level 3 (Level 2), FIDO2 CTAP2, RFC 9052 i 9053 (COSE), RFC 8949 (CBOR) | Drugi składnik: klucze bezpieczeństwa i passkeys | 
| Hasła | bcrypt, Argon2 (RFC 9106) | Przechowywanie i polityka haseł | 
| JWT | RFC 7519 (JWT), RFC 7515, RFC 8725, RFC 6750 | Token sesji i autoryzacja | 

### 7.2 OpenID Connect i OAuth 2.0 — SSO i federacja tożsamości

**Pojęcia.** *Single Sign-On (SSO)* jednorazowe uwierzytelnienie u dostawcy tożsamości pozwala logować się do wielu aplikacji bez ponownego wpisywania hasła. *Federacja tożsamości* oznacza, że aplikacja ufa potwierdzeniu tożsamości wystawionemu przez zewnętrznego dostawcę (IdP) zamiast samodzielnie weryfikować dane uwierzytelniające. W systemie dostawcą jest Google, a ZTID pełni rolę *Relying Party* (RP).

**OAuth 2.0 a OpenID Connect.** OAuth 2.0 (RFC 6749) jest protokołem *autoryzacji*, czyli delegowania dostępu do zasobów, i nie definiuje, kim jest użytkownik. OpenID Connect (OIDC Core 1.0) dodaje do niego warstwę *uwierzytelniania*: zakres `openid`, **token ID** (JWT z danymi o zalogowanym użytkowniku), standardowe claimy oraz dokument wykrywania usług (*Discovery*).

**Role (RFC 6749)**

| Rola OAuth | W systemie |
| --- | --- |
| Właściciel zasobu | Użytkownik |
| Klient | Backend ZTID (klient poufny, posiada `client_secret`) |
| Serwer autoryzacji / IdP | Google |

**Przepływ Authorization Code (RFC 6749)**

| Krok | Opis |
| --- | --- |
| 1 | Backend przekierowuje użytkownika na punkt autoryzacji Google z parametrami `client_id`, `redirect_uri`, `response_type=code`, `scope=openid email profile`, `state`, `nonce` |
| 2 | Google uwierzytelnia użytkownika (SSO: jeśli ma aktywną sesję Google, nie wpisuje hasła) i pyta o zgodę |
| 3 | Google przekierowuje przeglądarkę na `GOOGLE_REDIRECT_URI` z jednorazowym `code` i niezmienionym `state` |
| 4 | Backend wymienia `code` na tokeny bezpośrednio z serwerem Google (kanał *back-channel*, z `client_secret`). Odpowiedź zawiera m.in. `id_token` |
| 5 | Backend weryfikuje token ID i tworzy lub łączy konto lokalne |

Dane uwierzytelniające użytkownika nigdy nie trafiają do aplikacji, a kod autoryzacyjny, który przechodzi przez przeglądarkę, jest bezużyteczny bez `client_secret`.

**Parametry ochronne**

| Parametr | Standard | Zadanie |
| --- | --- | --- |
| `state` | RFC 6749  | Wiąże odpowiedź z rozpoczętym przepływem; chroni przed CSRF i odpowiedziami z obcych przepływów |
| `nonce` | OIDC Core | Wiąże token ID z żądaniem; chroni przed ponownym użyciem przechwyconego tokena |
| Kod autoryzacyjny | RFC 6749 | Jednorazowy i krótkotrwały |

**Walidacja tokena ID (OIDC Core).** Token ID jest JWT podpisanym przez Google (klucze publiczne z zestawu JWKS). Backend sprawdza podpis, wystawcę (`iss`), odbiorcę (`aud` = nasz `client_id`), termin ważności (`exp`) oraz `nonce`. Dodatkowo aplikacja wymaga `email_verified = true`.

**Używane claimy**

| Claim | Znaczenie |
| --- | --- |
| `sub` | Stały, unikalny identyfikator użytkownika u Google — podstawa powiązania (`google_subject`) |
| `email`, `email_verified` | Adres e-mail i informacja, czy Google go potwierdziło |
| `given_name`, `family_name` | Imię i nazwisko (profil nowego konta) |

**Federacja kont.** Konto jest wyszukiwane po `sub`, w drugiej kolejności po adresie e-mail. Pole `auth_provider` przyjmuje wartości `password`, `google` albo `linked` (konto z hasłem powiązane z Google). Federacja dotyczy wyłącznie roli `client`.

### 7.3 TOTP jako uwierzytelnianie wieloskładnikowe

**HOTP (RFC 4226).** Jednorazowy kod oparty na liczniku: `HOTP(K, C) = Truncate(HMAC-SHA-1(K, C)) mod 10^d`. Klucz `K` to współdzielony sekret, `C` to 8-bajtowy licznik, a *dynamic truncation* wybiera 4 bajty z wyniku HMAC na podstawie ostatniego półbajtu i zostawia 31 bitów. Kod ma co najmniej 6 cyfr.

**TOTP (RFC 6238).** Zastępuje licznik czasem: `T = floor((t − T0) / X)`, gdzie `t` to czas Unix, `T0 = 0`, a `X = 30 s` to krok. Kod to `HOTP(K, T)`. Weryfikator i aplikacja użytkownika znają ten sam sekret i niezależnie liczą ten sam kod, więc kod nie wymaga synchronizacji z serwerem, a w każdym 30-sekundowym oknie jest inny. Domyślnym algorytmem jest HMAC-SHA-1, dopuszczone są SHA-256 i SHA-512.

**Rejestracja sekretu.** Serwer losuje sekret (160 bitów, zgodnie z zaleceniem RFC 4226, które wymaga minimum 128 bitów), koduje go w Base32 (RFC 4648) i przekazuje aplikacji w adresie `otpauth://totp/...` (format *Key URI* opracowany przez Google Authenticator, nie jest standardem IETF), zwykle jako kod QR.

**Walidacja zgodnie z RFC 6238**

| Wymaganie RFC | Realizacja w systemie |
| --- | --- |
| Tolerancja opóźnień i rozbieżności zegarów, zalecane co najwyżej jeden krok | Akceptowany krok poprzedni, bieżący i następny |
| Weryfikator **nie może** przyjąć drugi raz kodu zaakceptowanego wcześniej | `totp_last_used_step`, atomowy zapis (4.4) |
| Ograniczanie zgadywania (RFC 4226) | Limit 5 prób na wyzwanie MFA oraz limity żądań (8.6) |

**Właściwości i ograniczenia.** TOTP nie wymaga łączności aplikacji z serwerem i działa z dowolną aplikacją uwierzytelniającą. Sekret musi być jednak przechowywany po stronie serwera (stąd szyfrowanie w bazie, 8.3), a kod można wyłudzić phishingiem i przekazać w czasie rzeczywistym — tej wady nie ma WebAuthn (7.4).

### 7.4 WebAuthn — klucze bezpieczeństwa

**Czym jest.** *Web Authentication*  to API przeglądarki umożliwiające uwierzytelnianie kluczem publicznym. Razem z protokołem CTAP2 (FIDO Alliance), którym przeglądarka rozmawia z urządzeniem, tworzy standard **FIDO2**. 

| Uczestnik | W systemie |
| --- | --- |
| *Relying Party* (RP) | Backend ZTID, identyfikator RP = `DOMAIN` |
| Klient WebAuthn | Przeglądarka (`navigator.credentials`) |
| *Authenticator* | Klucz sprzętowy (USB, NFC, BLE) albo telefon przez transport *hybrid*; w ogólności także wbudowane (Windows Hello, Touch ID) |

**Passkey.** Passkey to poświadczenie WebAuthn, które zwykle jest wykrywalne (*discoverable*) i może być synchronizowane między urządzeniami użytkownika (flagi *backup eligible* i *backup state*). W systemie passkeys i klucze sprzętowe pełnią rolę **drugiego składnika** obok hasła, jako alternatywa dla TOTP. Logowanie wyłącznie passkey (bez hasła) nie jest wdrożone.

**Rejestracja**

| Krok | Opis |
| --- | --- |
| 1 | RP generuje losowy *challenge* i opcje (identyfikator RP, dane użytkownika, algorytmy, lista kluczy do wykluczenia) |
| 2 | Przeglądarka wywołuje `navigator.credentials.create()`, a authenticator po geście użytkownika generuje **parę kluczy dla danego RP ID** |
| 3 | Authenticator zwraca identyfikator poświadczenia, klucz publiczny (COSE), `authenticatorData` i `clientDataJSON` |
| 4 | RP weryfikuje: `type` = `webauthn.create`, zgodność `challenge`, origin, hash identyfikatora RP w `authenticatorData`, flagę obecności użytkownika oraz strukturę atestacji. Zapisuje identyfikator i klucz publiczny |

**Uwierzytelnienie**

| Krok | Opis |
| --- | --- |
| 1 | RP generuje nowy challenge i listę dozwolonych poświadczeń użytkownika (`allowCredentials`) |
| 2 | Przeglądarka wywołuje `navigator.credentials.get()`; authenticator po geście użytkownika **podpisuje** kluczem prywatnym ciąg `authenticatorData ‖ SHA-256(clientDataJSON)` |
| 3 | RP weryfikuje podpis zapisanym kluczem publicznym oraz: `type` = `webauthn.get`, `challenge`, origin, hash identyfikatora RP, flagę obecności użytkownika i **licznik podpisów** (musi rosnąć; spadek może oznaczać sklonowany klucz) |

**Dane w `authenticatorData`.** Hash SHA-256 identyfikatora RP (32 B), flagi (obecność użytkownika UP, weryfikacja użytkownika UV, możliwość kopii zapasowej BE, stan kopii BS, dołączone dane poświadczenia AT), licznik podpisów (4 B) oraz — przy rejestracji — AAGUID (identyfikator modelu authenticatora), identyfikator poświadczenia i klucz publiczny. Flagi BE i BS decydują o polach `device_type` i `backed_up`. Synchronizowane passkeys zwykle zgłaszają licznik równy 0, co biblioteka akceptuje.

**Dlaczego WebAuthn odporny jest na phishing.** Para kluczy jest powiązana z RP ID, a przeglądarka dołącza do podpisywanych danych rzeczywisty origin strony. Fałszywa witryna na innej domenie nie może uzyskać poprawnej asercji, nawet gdy użytkownik jest przekonany, że loguje się do właściwego serwisu. Serwer przechowuje wyłącznie klucze publiczne, więc wyciek bazy nie ujawnia sekretów, a każda witryna ma inny klucz, co uniemożliwia śledzenie użytkownika między serwisami.

**Atestacja i AAGUID.** Atestacja pozwala RP sprawdzić, jakiego producenta jest klucz. System jej nie wymaga (`none`), więc AAGUID jest deklaracją authenticatora, a nie dowodem. Służy wyłącznie do wyświetlenia przyjaznej nazwy z katalogu `WEBAUTHN_KNOWN_AUTHENTICATORS`.

### 7.5 Hasła — bcrypt (oraz Argon2)

**bcrypt.** Algorytm opisany przez N. Provosa i D. Mazièresa (USENIX 1999), oparty na szyfrze Blowfish z celowo kosztowną procedurą ustawiania klucza (*eksblowfish*). Nie ma własnego numeru RFC.

| Cecha | Opis |
| --- | --- |
| Sól | 128 bitów, losowa dla każdego hasha — brak tablic tęczowych i jednakowych hashy dla tych samych haseł |
| Współczynnik kosztu | Parametr `cost`: koszt obliczeniowy rośnie jak `2^cost`, więc można go podnosić wraz ze wzrostem mocy sprzętu (*adaptacyjność*) |
| Format | `$2b$<cost>$<22 znaki soli><31 znaków hasha>`, razem 60 znaków; sól i parametry są częścią zapisu |
| Weryfikacja | Hasło jest haszowane z solą i kosztem z zapisanego hasha, a wyniki porównywane |
| Ograniczenia | Maksymalnie 72 bajty hasła (reszta jest ignorowana), niewielkie zapotrzebowanie na pamięć, więc słabsza odporność na GPU/ASIC niż funkcje *memory-hard* |

**Argon2 (RFC 9106).** Funkcja *memory-hard*, zwycięzca konkursu Password Hashing Competition. Wariant **Argon2id** łączy odporność na ataki typu *side-channel* z odpornością na GPU. Zapotrzebowanie na dużą pamięć utrudnia równoległe łamanie na wyspecjalizowanym sprzęcie. System używa profilu *low-memory* z RFC 9106, który dla nowych haseł jest domyślny.

**Migracja bcrypt → Argon2.** System rozpoznaje oba formaty. Hash bcrypt (lub Argon2 ze słabszymi parametrami) jest poprawnie weryfikowany, a po udanym logowaniu — gdy aplikacja zna hasło jawne — zastępowany nowym hashem Argon2 (`needs_rehash`). Użytkownik nie musi nic robić.

**Polityka haseł.** Minimalna długość 15 znaków bez MFA i 8 znaków przy MFA odpowiada wytycznym NIST SP 800-63B (hasło jako jedyny składnik wymaga większej długości niż przy MFA), a lokalna lista zakazanych haseł odrzuca popularne wartości. Błędy logowania nie ujawniają, czy konto istnieje.

### 7.6 JWT — token sesji i autoryzacja

**Budowa (RFC 7519, RFC 7515).** JWT składa się z trzech części kodowanych w base64url i oddzielonych kropkami: `nagłówek.payload.podpis`. Nagłówek zawiera algorytm (`alg`), payload — *claimy*, a podpis (JWS) chroni integralność obu pierwszych części. Payload **nie jest szyfrowany**: każdy posiadacz tokena może go odczytać, dlatego nie zawiera danych wrażliwych.


**Podpis HS256 (RFC 7518).** Algorytm HMAC z SHA-256 używa jednego klucza symetrycznego (`SECRET_KEY`) do podpisywania i weryfikacji. Klucz musi mieć długość co najmniej 256 bitów.

**Claimy w systemie**

| Claim | Znaczenie |
| --- | --- |
| `sub` | Identyfikator użytkownika (UUID) |
| rola | `client` albo `technician` — podstawa autoryzacji (RBAC) |
| typ tokena | `access`; odróżnia token dostępowy od innych rodzajów tokenów |
| `iat`, `exp` | Czas wystawienia i wygaśnięcia (RFC 7519) |

**Przesyłanie (RFC 6750).** Token jest przekazywany w nagłówku `Authorization: Bearer <token>` . Każdy posiadacz tokena jest traktowany jak jego właściciel, dlatego RFC 6750 wymaga, aby cały ruch szedł przez TLS.

**Weryfikacja przy każdym żądaniu.** Backend sprawdza podpis, termin ważności i typ tokena `access`, a następnie odczytuje `sub` i rolę. Wymaganie typu odpowiada zaleceniu RFC 8725 rozróżniania rodzajów tokenów.

**Model sesji.** JWT jest bezstanowy, więc nie da się go unieważnić przed `exp`. Dlatego token dostępowy żyje krótko (15 minut), a długotrwałą sesję zapewnia nieprzezroczysty **refresh token** (30 dni), przechowywany w bazie wyłącznie jako hash, zużywany przy każdym odświeżeniu (rotacja) i unieważniany przy wylogowaniu, wyłączeniu MFA oraz użyciu kodu odzyskiwania (4.2).

**Zalecenia RFC 8725 istotne dla projektu**

- Wymuszać listę dozwolonych algorytmów przy weryfikacji i nigdy nie akceptować `none`.
- Przechowywać klucz podpisu poza repozytorium, w unikalnej losowej wartości dla każdego wdrożenia.
- Nie umieszczać w payloadzie danych wrażliwych.
- Pamiętać, że rola w tokenie zmienia się dopiero po wygaśnięciu starego tokena (maksymalnie 15 minut).

### 7.7 Standardy pomocnicze

| Mechanizm | Zastosowanie |
| --- | --- |
| HMAC (RFC 2104) z `SECRET_KEY` | Klucz limitu logowań dla konta: adres e-mail nie jest przechowywany w magazynie limitów w postaci jawnej |
| SHA-256 (FIPS 180-4) | Hashe refresh tokenów oraz wartości jednorazowych (wyzwania MFA, kody odzyskiwania, `state`, `nonce`, kody wymiany) |
| Fernet (biblioteka `cryptography`) | Szyfrowanie sekretu TOTP w bazie (AES w trybie CBC z uwierzytelnieniem HMAC-SHA-256) |
| Generator kryptograficzny (`secrets`) | Wartości losowe: wyzwania MFA, `state`, `nonce`, kody wymiany (256 bitów) |
| Porównanie w stałym czasie (`hmac.compare_digest`) | Porównywanie kodów TOTP |

## 8. Zabezpieczenia i ochrona wdrożona

Rozdział zbiera mechanizmy ochronne działające w systemie. Opis protokołów i ich standardów znajduje się w rozdziale 7.

### 8.1 Mapa zagrożeń i zabezpieczeń

| Zagrożenie | Zabezpieczenie |
| --- | --- | 
| Zgadywanie haseł, credential stuffing | Limity żądań, polityka haseł, ogólny błąd `401` | 
| Kradzież bazy danych | Hashe haseł (Argon2 / bcrypt), hashe tokenów i kodów, zaszyfrowany sekret TOTP, klucze publiczne zamiast sekretów WebAuthn | 
| Ponowne użycie kodu TOTP | Numer ostatniego kroku (`totp_last_used_step`), atomowy zapis | 
| Zgadywanie kodów drugiego składnika | Maks. 5 prób na wyzwanie, limity per konto i per IP | 
| Phishing drugiego składnika | WebAuthn (powiązanie z origin i RP ID) | 
| Powtórzenie asercji WebAuthn | Jednorazowy challenge, licznik podpisów | 
| Użycie challenge'a w złym celu lub w cudzym logowaniu | Pole `purpose`, powiązanie z wyzwaniem MFA | 
| Wyścigi (dwa żądania naraz) | Operacje atomowe: `DELETE ... RETURNING`, `UPDATE` warunkowy, `SELECT ... FOR UPDATE` | 
| Dodanie własnego czynnika przez przejęty token dostępowy | Ponowne uwierzytelnienie (hasło lub istniejący składnik) | 
| Wyciek tokena | Krótki czas życia tokena dostępowego, rotacja i unieważnianie refresh tokenów | 
| CSRF i podszywanie się w OAuth | `state`, `nonce`, jednorazowe kody wymiany |
| Zalewanie bazy rekordami | Limit aktywnych challenge'ów, limity żądań, sprzątanie | 

### 8.2 Hasła

- Nowe hashe Argon2 (profil RFC 9106 low-memory), zgodność z bcrypt i automatyczna aktualizacja hasha po udanym logowaniu (7.5).
- Polityka: minimum 15 znaków bez MFA, 8 z MFA, lista zakazanych haseł.
- Wszystkie błędy logowania zwracają ten sam `401`; wartości o złym typie są traktowane jak błędne dane.
- Konta utworzone przez Google nie mają hasła (`password_hash` ma wartość `NULL`) i nie logują się hasłem.

### 8.3 Drugi składnik: TOTP

| Zabezpieczenie | Opis |
| --- | --- |
| Szyfrowanie sekretu | Fernet, klucz wyprowadzany z `TOTP_ENCRYPTION_KEY`; klucz musi być ustawiony i różny od `SECRET_KEY` (sprawdzane przy starcie aplikacji) |
| Aktywacja dopiero po potwierdzeniu | Sekret zapisany podczas konfiguracji nie jest uznawany za poświadczenie, dopóki użytkownik nie potwierdzi kodu; niepotwierdzony sekret nie przechodzi weryfikacji |
| Ochrona przed powtórzeniem | Kod przyjmowany tylko dla kroku nowszego niż `totp_last_used_step`; zapis jako warunkowy `UPDATE`, więc równoległe żądania z tym samym kodem nie przejdą oba |
| Reset przy zmianie sekretu | Nowa konfiguracja i wyłączenie TOTP zerują `totp_last_used_step` |
| Ponowne uwierzytelnienie | Wyłączenie TOTP i dodanie TOTP do konta z innym składnikiem wymaga hasła albo kodu |
| Porównanie kodów | W stałym czasie, bez przerywania po pierwszym trafieniu |

### 8.4 Drugi składnik: WebAuthn

| Zabezpieczenie | Opis |
| --- | --- |
| Challenge jednorazowy i atomowy | Zużywany jednym `DELETE ... RETURNING`; z dwóch równoległych żądań tylko jedno otrzyma challenge. Usunięcie jest zatwierdzane od razu, więc nieudana weryfikacja nie pozostawia challenge'a do ponownego użycia |
| Wygaśnięcie | Sprawdzane po stronie bazy; wygasły challenge jest usuwany i odrzucany |
| Cel (`purpose`) | Challenge z rejestracji nie zadziała przy logowaniu i odwrotnie (ograniczenie `CHECK` w bazie) |
| Powiązanie z wyzwaniem MFA | Challenge logowania jest przypisany do konkretnego wyzwania MFA; nowe opcje zastępują poprzednie |
| Origin i RP ID | Weryfikowane względem `FRONTEND_URL` i `DOMAIN`; asercja z innej domeny jest odrzucana |
| Dozwolone klucze | `allowCredentials` zawiera tylko klucze danego użytkownika; konto bez kluczy dostaje `400`, żeby przeglądarka nie proponowała dowolnych kluczy wykrywalnych |
| Licznik podpisów | Aktualizowany po każdym logowaniu; spadek powoduje odrzucenie asercji |
| Duplikaty | `excludeCredentials`, klucz główny `credential_id`; kolizja daje `409` |
| Ponowne uwierzytelnienie | Dodanie klucza do konta z MFA i usunięcie klucza wymaga hasła albo istniejącego składnika; użytkownik bez hasła (konto Google) potwierdza kodem TOTP lub kodem odzyskiwania |
| Limity zasobów | Maks. 10 kluczy na konto; maks. 5 aktywnych challenge'ów na użytkownika i cel (najstarsze są usuwane) |
| Jednolita weryfikacja użytkownika | Ta sama wartość `userVerification` w opcjach rejestracji, opcjach logowania i obu weryfikacjach |
| Błędy | Klient dostaje ogólne komunikaty; szczegóły błędów biblioteki trafiają do logu serwera |
| Walidacja wejścia | Niepoprawny UUID lub struktura poświadczenia daje `400`, a nie `500` |

### 8.5 Kody odzyskiwania

- Przechowywane wyłącznie jako hashe, każdy zużywany jednokrotnie (warunkowy `UPDATE`).
- Wydawane tylko raz, przy dodaniu pierwszego składnika, i usuwane po utracie ostatniego.
- Działają dla każdego konta z MFA, także tylko z kluczem WebAuthn.
- Użycie kodu unieważnia wszystkie refresh tokeny.

### 8.6 Ograniczanie liczby żądań i prób

| Endpoint | Limit | Co się liczy |
| --- | --- | --- |
| `POST /login` — adres IP | 20 / 15 min | Tylko nieudane logowania (`401`); biuro za wspólnym NAT nie jest blokowane przez udane logowania |
| `POST /login` — konto (klucz HMAC e-maila) | 10 / 15 min | Nieudane logowania **oraz** logowania, które otworzyły wyzwanie MFA; bez tego znający hasło mógłby bez ograniczeń tworzyć nowe wyzwania, a każde daje 5 prób kodu |
| `POST /login/mfa` | 30 / 15 min na IP | Nieudane żądania |
| `POST /login/mfa/webauthn/options` | 30 / 15 min na IP | Wszystkie żądania |
| `POST /login/mfa/webauthn` | 30 / 15 min na IP | Nieudane żądania |
| Operacje wymagające ponownego uwierzytelnienia (konfiguracja i wyłączenie TOTP, opcje rejestracji klucza, usunięcie klucza) | 10 / 15 min na użytkownika | Odrzucone próby (`401`) |
| Opcje rejestracji klucza i rejestracja klucza | 20 / godz. na użytkownika | Wszystkie żądania |
| Pojedyncze wyzwanie MFA | 5 prób | Każda próba TOTP, kodu odzyskiwania lub asercji; potem `423` |

Klucz „na użytkownika” to identyfikator użytkownika, a gdy nie jest jeszcze znany w momencie sprawdzania limitu — hash nagłówka `Authorization`.

> **Uwaga operacyjna.** Domyślny magazyn limitów `memory://` nie jest współdzielony między procesami i resetuje się po restarcie. Wiele instancji aplikacji wymaga wspólnego backendu wskazanego przez `RATELIMIT_STORAGE_URI`.

### 8.7 Sesje, tokeny i kontrola dostępu

- Chronione endpointy wymagają JWT jako `Bearer`; backend weryfikuje podpis, termin ważności i typ `access`.
- Endpointy technika sprawdzają rolę `technician`. Endpointy klienta filtrują zgłoszenia po identyfikatorze właściciela z tokena.
- Brak lub nieprawidłowy token zwraca `401`. Odmowa dostępu do zasobu lub roli jest w wybranych ścieżkach zwracana jako `404`, aby nie ujawniać istnienia zasobu.
- Refresh tokeny: wartość losowa, w bazie tylko SHA-256, rotacja przy każdym odświeżeniu, unieważnianie przy wylogowaniu, wyłączeniu TOTP, usunięciu klucza WebAuthn i użyciu kodu odzyskiwania.
- CORS ogranicza API do skonfigurowanych originów (domyślnie `http://localhost:5173`). CORS nie zastępuje uwierzytelniania ani autoryzacji.

### 8.8 Google OAuth

`state` i `nonce` są losowane dla każdego przepływu i przechowywane w bazie jako hashe z czasem wygaśnięcia; `state` jest jednorazowy i zużywany. Błąd weryfikacji tokena lub niezgodność `nonce` zużywa `state`. Token ID Google jest weryfikowany biblioteką `google-auth` (podpis, wystawca, odbiorca, ważność), a konto jest akceptowane tylko z potwierdzonym adresem e-mail i tylko dla roli `client`. Kod wymiany dla frontendu jest jednorazowy, krótkotrwały i przechowywany jako hash, więc tokeny nie pojawiają się w adresie URL.

### 8.9 Higiena danych, błędów i sprzątanie

- Wartości jednorazowe (wyzwania MFA, kody odzyskiwania, `state`, `nonce`, kody wymiany, refresh tokeny) są w bazie wyłącznie jako hashe.
- Challenge'e WebAuthn są jednorazowe i krótkotrwałe; nie stanowią sekretu, ale nie można ich użyć ponownie.
- Błędy weryfikacji WebAuthn nie ujawniają szczegółów biblioteki.

### 8.10 Znane ograniczenia i ryzyka

| Obszar | Ryzyko | Zalecenie |
| --- | --- | --- |
| Tokeny w `localStorage` | XSS w kontekście aplikacji może ujawnić access i refresh tokeny | Minimalizować ryzyko wstrzyknięcia skryptów, ograniczać dostęp do sekretów |
| Limity logowania | Magazyn `memory://` jest lokalny dla procesu | Wspólny backend przez `RATELIMIT_STORAGE_URI` |
| Transport | Brak TLS w konfiguracji repozytorium; WebAuthn działa tylko w bezpiecznym kontekście (HTTPS lub `localhost`) | HTTPS na reverse proxy, zabezpieczenie połączeń z bazą |
| Statusy zgłoszeń | Brak macierzy przejść — technik ustawia dowolny status | Świadomie zaakceptować lub dodać walidację przejść w API |
| Pierwszy drugi składnik | Dodanie pierwszego składnika nie wymaga ponownego uwierzytelnienia, więc przejęty token dostępowy pozwala włączyć MFA z własnym kluczem | Dla kont stworzonych przy pomocy hasła wymagać hasła lub wymagać kolejnego potwierdzenia dla wszystkich kont (np. kod wysyłany na adres email) |
| Kody odzyskiwania | Brak endpointu do wygenerowania nowych kodów po ich wyczerpaniu | Dodać endpoint regeneracji z ponownym uwierzytelnieniem |
| Atestacja WebAuthn | Nie jest weryfikowana (`none`); AAGUID służy tylko do wyświetlania nazwy | Włączyć atestację i zaufane źródła certyfikatów tylko wtedy, gdy wymagane są konkretne modele kluczy |
| Klucze obce WebAuthn | `webauthn_credentials.user_id` i `webauthn_challenges.user_id` nie mają `ON DELETE CASCADE`, co blokuje usunięcie użytkownika z kluczami | Dodać `ON DELETE CASCADE` w migracji |
| Limity pozostałych endpointów | `/register`, `/refresh`, `/google/exchange` nie mają limitów | Dodać limity |
| Role w JWT | Zmiana roli działa po wygaśnięciu tokena dostępowego (do 15 minut) | Akceptować albo skrócić czas życia tokena |

### 8.11 Wymagania operacyjne

| Obszar | Wymaganie |
| --- | --- |
| Konfiguracja | Zmienne środowiskowe; wzór w `.env.example`. Rzeczywiste sekrety nie mogą trafiać do repozytorium |
| Sekrety | Wartość domyślna `SECRET_KEY` (`change-me-in-development`) służy wyłącznie do developmentu. W każdym wdrożeniu należy ustawić unikalny, losowy sekret oraz osobny sekret szyfrujący TOTP |
| WebAuthn | `DOMAIN` — domena RP (bez schematu i portu; jej zmiana unieważnia zarejestrowane klucze); `FRONTEND_URL` — dokładny origin przeglądarki; `MFA_CHALLENGE_MINUTES` — ważność wyzwań |
| Dostosowanie do środowiska | `SECRET_KEY`, `TOTP_ENCRYPTION_KEY`, `DATABASE_URL`, poświadczenia Google OAuth, `CORS_ORIGINS`, `DOMAIN`, `FRONTEND_URL`, czasy ważności |
| Zadania cykliczne | `flask auth cleanup` z crona |
| TLS | Repozytorium nie konfiguruje TLS (ani we Flasku, ani w `docker-compose.yml`). Ruch produkcyjny należy kierować przez HTTPS, np. z terminacją TLS na reverse proxy, a połączenia do bazy zabezpieczyć zgodnie z infrastrukturą |

## 9. Najważniejsze endpointy

Wszystkie ścieżki mają prefiks `/api`.

### Kontrola, konto i tokeny

| Endpoint | Dostęp | Opis |
| --- | --- | --- |
| `GET /api/health` | Publiczny | Kontrola działania |
| `POST /api/auth/register` | Publiczny | Rejestracja; zwraca tokeny (`201`) |
| `POST /api/auth/login` | Publiczny | E-mail i hasło; zwraca tokeny albo `{mfa_required, challenge_id, methods}` |
| `POST /api/auth/login/mfa` | Publiczny (wyzwanie) | `challenge_id` + `code` (TOTP lub kod odzyskiwania); zwraca tokeny |
| `POST /api/auth/refresh` | Refresh token | Rotacja; zwraca nową parę tokenów |
| `POST /api/auth/logout` | Refresh token | Unieważnia przekazany refresh token (`204`) |

### MFA: TOTP

| Endpoint | Dostęp | Opis |
| --- | --- | --- |
| `POST /api/auth/mfa/totp/setup` | Zalogowany | Zwraca `secret` i `provisioning_uri`; przy koncie z innym składnikiem wymaga `password` lub `code` |
| `POST /api/auth/mfa/totp/confirm` | Zalogowany | `code`; zwraca `recovery_codes` (tylko przy pierwszym składniku, w przeciwnym razie `null`) |
| `POST /api/auth/mfa/totp/disable` | Zalogowany | `password` lub `code` (TOTP / odzyskiwania); `204` |

### MFA: WebAuthn

| Endpoint | Dostęp | Opis |
| --- | --- | --- |
| `POST /api/auth/mfa/webauthn/options` | Zalogowany | Opcje rejestracji; przy koncie z MFA wymaga `password` lub `code`; zwraca `webauthn_challenge_id` i `options` |
| `POST /api/auth/mfa/webauthn` | Zalogowany | `webauthn_challenge_id`, `credential`, opcjonalnie `name`; zwraca `recovery_codes` (lub `null`) i dane klucza |
| `GET /api/auth/mfa/webauthn` | Zalogowany | Lista kluczy: `id`, `name`, `device_type`, `backed_up`, `transports`, `last_used` |
| `PATCH /api/auth/mfa/webauthn/<id>` | Zalogowany | Zmiana nazwy (`name`) |
| `DELETE /api/auth/mfa/webauthn/<id>` | Zalogowany | `password` lub `code`; zwraca `{deleted, mfa_disabled}` |
| `POST /api/auth/login/mfa/webauthn/options` | Publiczny (wyzwanie) | `challenge_id`; zwraca `webauthn_challenge_id` i `options` |
| `POST /api/auth/login/mfa/webauthn` | Publiczny (wyzwanie) | `challenge_id`, `webauthn_challenge_id`, `credential`; zwraca tokeny |

### Google, profil i zgłoszenia

| Obszar | Endpointy | Dostęp |
| --- | --- | --- |
| Google | `GET /api/auth/google/start`, `GET /api/auth/google/callback`, `POST /api/auth/google/exchange` | Publiczny przepływ OAuth |
| Profil | `/api/users/me` oraz operacje profilu | Zalogowany użytkownik |
| Zgłoszenia klienta | `/api/tickets` i `/api/tickets/<uuid>` | Klient, tylko własne dane |
| Zgłoszenia technika | `/api/technician/tickets` i `/api/technician/tickets/<uuid>` | Rola technika |

### Kody odpowiedzi w uwierzytelnianiu

| Kod | Znaczenie |
| --- | --- |
| `400` | Niepoprawne dane wejściowe (typ, UUID, struktura poświadczenia) albo brak zarejestrowanego klucza przy logowaniu WebAuthn |
| `401` | Błędne dane logowania, kod, challenge lub weryfikacja WebAuthn; brak ponownego uwierzytelnienia |
| `404` | Brak użytkownika lub klucza |
| `409` | Klucz już zarejestrowany albo przekroczony limit kluczy |
| `423` | Wyzwanie MFA zablokowane po 5 próbach |
| `429` | Przekroczony limit żądań |

Szczegóły żądań, odpowiedzi i uruchamiania znajdują się w głównym pliku `README.md` repozytorium. Pełny katalog endpointów klienta i technika jest zdefiniowany w `app/api/Client/` oraz `app/api/Technician/`.

## Testy aplikacji 
W trakcie wdrożenia przeprowadzone zostały testy aplikacji. Sprawdzono poprawność logiki biznesowej (brak możliwość dodania nowych komentarzy do zarchizowanego ticketu itp.). Sprawdzono działanie logowania rejestracji MFA itd. 

Frontend sprawdzono pod względem podstawowych XSS i ich sanityzacji (np. wstrzygnięcie w pole zgłoszenia `<script>alert('XSS-Test')</script>`) oraz podatność typu IDOR (Insecure Direct Obejct Reference), jak i BAC (Broken Access Control). 

Podczas testowania MFA zlokalizowano podatnośi: 
- możliwe reużycie kodu TOTP po 1. udanym zalogowanu. Poprawiono aplikację sprawdzająć czy dany kod nie został użyty. 
- znaleziono też potencjalne podatność związane z Race Condition. Wprowadzono izolację wątków i wartości atomowe w newralgicznych miejscach

Podczas testowania logowania konta Google znaleziono:
- przepływ nie używał PKCE (Proof Key for Code Exchange), dodano code_challenge 
- state nie był zapisywany po stronie serwera i nie był powiązany z esją przeglądarki. Potencjalne CSRF (Cross-Site Request Forgery). Powiązano state z ciasteczkiem 'HTTpOnly'