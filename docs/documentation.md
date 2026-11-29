# Dokumentacja Techniczna

*System obsługi zgłoszeń serwisowych · Flask · React/TypeScript · PostgreSQL*

## 1. Cel i zakres

ZTID jest aplikacją do obsługi zgłoszeń serwisowych. **Klient** tworzy zgłoszenia i komunikuje się z technikiem przez komentarze. **Technik** przegląda zgłoszenia, przypisuje je do siebie oraz zmienia ich status, kategorię i priorytet.

| Warstwa | Technologia | Rola |
| --- | --- | --- |
| Backend | Flask (REST API), SQLAlchemy, Alembic | Logika biznesowa, uwierzytelnianie, dostęp do danych |
| Frontend | React, TypeScript, Vite, Axios | Widoki klienta i technika, sesja w przeglądarce |
| Baza danych | PostgreSQL | Dane aplikacji, identyfikatory UUID |
| Tożsamość | JWT, TOTP (MFA), Google OAuth 2.0 / OIDC | Logowanie; MFA i Google są opcjonalne |

### Role w systemie

| Rola | Główne możliwości |
| --- | --- |
| `client` | Rejestracja, logowanie (także przez Google), zarządzanie profilem, tworzenie zgłoszeń, podgląd własnych zgłoszeń, edycja i usuwanie zgłoszeń w statusie `new` bez technika, komentarze |
| `technician` | Logowanie, zarządzanie profilem, przeglądanie i przypisywanie zgłoszeń, zmiana statusu, kategorii i priorytetu, komentarze, historia statusów |

## 2. Architektura

Frontend komunikuje się z API przez Axios. Zalogowane żądania zawierają token JWT w nagłówku `Authorization: Bearer`. Backend weryfikuje token i rolę, a następnie obsługuje żądanie przez warstwę API, SQLAlchemy i PostgreSQL. Integracja z Google jest opcjonalna i wymaga skonfigurowania poświadczeń.

*Diagram 1. Architektura systemu*

&#91;embedded content: architektura systemu · 5 komponentów\]

### Główne komponenty

| Komponent | Odpowiedzialność |
| --- | --- |
| `frontend/src/` | Widoki klienta i technika, zarządzanie sesją w przeglądarce oraz klient API |
| `app/api/auth.py` | Rejestracja, logowanie, MFA, Google OAuth, odświeżanie i unieważnianie tokenów |
| `app/api/Client/` | Profil użytkownika i operacje klienta na własnych zgłoszeniach |
| `app/api/Technician/` | Operacje technika na zgłoszeniach |
| `app/auth/` | Hasła, JWT, dekoratory uwierzytelniające i narzędzia MFA |
| `app/models/` | Modele SQLAlchemy i wartości wyliczeniowe |
| `app/database.py` | Sesje SQLAlchemy oraz uruchamianie migracji |
| `db/migrations/` | Wersjonowanie schematu (Alembic) |

## 3. Przypadki użycia

Diagram przedstawia główne przypadki użycia i granicę systemu. Funkcje Google OAuth oraz MFA są opcjonalne z perspektywy użytkownika.

| Aktor | Przypadki użycia |
| --- | --- |
| Klient | Rejestracja, logowanie, logowanie przez Google, potwierdzenie MFA, profil, przeglądanie własnych zgłoszeń, tworzenie / edycja / usuwanie zgłoszeń, komentarze |
| Technik | Logowanie, potwierdzenie MFA, profil, przeglądanie i przypisywanie zgłoszeń, zmiana statusu / kategorii / priorytetu, komentarze, historia statusów |
| Google Identity | Uwierzytelnienie w przepływie „Zaloguj przez Google” |

Potwierdzenie MFA rozszerza (`<<extend>>`) logowanie hasłem oraz logowanie przez Google — tylko wtedy, gdy użytkownik ma włączone MFA.

*Diagram 2. Przypadki użycia*

&#91;embedded content: przypadki użycia · 3 aktorzy, 11 przypadków\]

## 4. Algorytmy

### 4.1 Logowanie hasłem i MFA

1. API normalizuje adres e-mail (usuwa spacje brzegowe, zamienia na małe litery) i wyszukuje konto.
2. Weryfikuje hasło. Błędne dane zwracają ogólny błąd `401`, bez rozróżniania nieistniejącego konta od nieprawidłowego hasła.
3. Jeśli zapis hasła wymaga aktualizacji, hasło jest ponownie haszowane przy udanym logowaniu.
4. Gdy MFA jest wyłączone, API wystawia access token JWT i refresh token. Gdy MFA jest włączone, wydaje krótkotrwałe wyzwanie zamiast tokenów.
5. Po poprawnym potwierdzeniu wyzwania API wystawia parę tokenów.

**Wyzwanie MFA**

| Parametr | Wartość |
| --- | --- |
| Identyfikacja | Hash wyzwania |
| Ważność | Konfigurowalna, domyślnie 5 minut |
| Limit prób | 5 prób kodu TOTP lub kodu odzyskiwania |
| Zużycie | Pomyślne użycie zużywa wyzwanie |

**Hasła**

| Zagadnienie | Zasada |
| --- | --- |
| Haszowanie | Argon2 (`argon2-cffi`, profil RFC 9106 low-memory) |
| Zgodność wsteczna | Istniejące hashe bcrypt są weryfikowane i po udanym logowaniu zastępowane hashem Argon2 |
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
- **Wyłączenie MFA** oraz **wykorzystanie kodu odzyskiwania** unieważniają wszystkie refresh tokeny użytkownika.
- **Frontend** automatycznie próbuje odświeżyć token po `401`, współdzieli równoległe próby odświeżenia, a po niepowodzeniu usuwa tokeny z pamięci przeglądarki.

*Diagram 3. Sekwencja logowania i odświeżania tokenów*

&#91;embedded content: logowanie i odświeżanie tokenów · 4 uczestników, 15 komunikatów\]

### 4.3 Logowanie Google

1. Backend tworzy losowe `state` i `nonce`, przechowuje ich hashe z terminem ważności i przekierowuje użytkownika do Google.
2. Callback sprawdza `state` i wymienia kod OAuth.
3. Backend weryfikuje token ID oraz `nonce` i wymaga potwierdzonego adresu e-mail.
4. Konto jest łączone po identyfikatorze Google lub adresie e-mail.
5. Backend wydaje jednorazowy kod wymiany o krótkim czasie życia.
6. Frontend wymienia ten kod na tokeny przez endpoint API.

Jeśli konto ma włączone MFA, również logowanie Google przechodzi przez wyzwanie MFA.

### 4.4 Obsługa zgłoszeń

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

> **Ograniczenie.** API ogranicza wartości do powyższego zbioru, ale nie definiuje pełnej macierzy dozwolonych przejść między statusami — technik może ustawić dowolny z nich. Historia przechowuje zmiany statusu, a nie wszystkie zmiany pól zgłoszenia.

## 5. Model danych

PostgreSQL przechowuje UUID jako identyfikatory oraz znaczniki czasu ze strefą czasową. Schemat jest zarządzany przez migracje Alembic w `db/migrations/`.

*Diagram 4. Diagram ER*

&#91;embedded content: diagram ER · 9 tabel\]

### Tabele

| Tabela | Przeznaczenie |
| --- | --- |
| `USERS` | Konta użytkowników: dane profilu, rola, hasło, MFA, powiązanie z Google |
| `TICKETS` | Zgłoszenia: tytuł, opis, kategoria, priorytet, status, klient i opcjonalny technik |
| `COMMENTS` | Komentarze do zgłoszeń |
| `TICKET_HISTORY` | Historia zmian statusu wraz z autorem zmiany |
| `REFRESH_TOKENS` | Hashe refresh tokenów, ważność i unieważnienie |
| `MFA_CHALLENGES` | Krótkotrwałe wyzwania MFA, licznik prób, zużycie |
| `MFA_RECOVERY_CODES` | Hashe kodów odzyskiwania i znacznik użycia |
| `OAUTH_STATES` | Hashe `state` i `nonce` z przepływu Google |
| `OAUTH_EXCHANGE_CODES` | Jednorazowe kody wymiany dla frontendu (hashe) |

### Wartości wyliczeniowe

| Pole | Dozwolone wartości | Uwagi |
| --- | --- | --- |
| Rola | `client`, `technician` | ENUM w bazie |
| Kategoria | `hardware`, `software`, `network`, `access`, `other` | ENUM w bazie |
| Status | `new`, `instatus`, `resolved`, `cancelled`, `archived` | ENUM w bazie |
| Priorytet | `low`, `medium`, `high` | Tekst walidowany przez API; nie jest ENUM w bazie |

### Zasady usuwania

- Usunięcie użytkownika usuwa jego zgłoszenia, tokeny oraz dane MFA i OAuth — o ile nie blokuje go istniejący wpis historii, który wskazuje go jako autora zmiany.
- Usunięcie zgłoszenia usuwa jego komentarze i historię statusów.

## 6. Struktura plików

```text
app/
  __init__.py                 Fabryka aplikacji Flask, konfiguracja i CORS
  database.py                 Połączenie, sesje i uruchamianie migracji
  extensions.py               Konfiguracja Flask-Limiter
  api/
    __init__.py               Rejestracja blueprintów i prefiksy endpointów
    auth.py                   Rejestracja, logowanie, MFA, OAuth i tokeny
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

## 7. Protokoły i zabezpieczenia

### Uwierzytelnianie i kontrola dostępu

- Chronione endpointy wymagają JWT jako `Bearer`; backend weryfikuje podpis, termin ważności i typ `access`.
- Endpointy technika sprawdzają rolę `technician`. Endpointy klienta filtrują zgłoszenia po identyfikatorze właściciela z tokena.
- Brak lub nieprawidłowy token zwraca `401`. Odmowa dostępu do zasobu lub roli jest w wybranych ścieżkach zwracana jako `404`, aby nie ujawniać istnienia zasobu.
- CORS ogranicza API do skonfigurowanych originów (domyślnie `http://localhost:5173`). CORS nie zastępuje uwierzytelniania ani autoryzacji.

### Hasła, MFA i limity

| Mechanizm | Szczegóły |
| --- | --- |
| Hasła | Hashe Argon2; zgodność wsteczna z bcrypt i aktualizacja hasha po udanym logowaniu |
| TOTP | Sekret szyfrowany przez Fernet kluczem wyprowadzanym z `TOTP_ENCRYPTION_KEY`, który musi być ustawiony i różny od `SECRET_KEY` |
| Kody odzyskiwania | Przechowywane jako hashe, zużywane jednokrotnie |
| Limity logowania | 5 nieudanych prób na klucz konta oraz 20 na adres IP w ciągu 15 minut |

> **Uwaga operacyjna.** Domyślny magazyn limitów `memory://` nie jest współdzielony między procesami i resetuje się po restarcie. Wiele instancji aplikacji wymaga wspólnego backendu wskazanego przez `RATELIMIT_STORAGE_URI`.

### Google OAuth

Integracja wykorzystuje OAuth 2.0 / OpenID Connect. `state` i `nonce` są losowane dla każdego przepływu i przechowywane w bazie jako hashe z czasem wygaśnięcia. Kod wymiany dla frontendu jest jednorazowy i również przechowywany jako hash. Token ID Google jest weryfikowany biblioteką `google-auth`, a konto jest akceptowane tylko z potwierdzonym adresem e-mail.

### Wymagania operacyjne

| Obszar | Wymaganie |
| --- | --- |
| Konfiguracja | Zmienne środowiskowe; wzór w `.env.example`. Rzeczywiste sekrety nie mogą trafiać do repozytorium |
| Sekrety | Wartość domyślna `SECRET_KEY` (`change-me-in-development`) służy wyłącznie do developmentu. W każdym wdrożeniu należy ustawić unikalny, losowy sekret oraz osobny sekret szyfrujący TOTP |
| Dostosowanie do środowiska | `SECRET_KEY`, `TOTP_ENCRYPTION_KEY`, `DATABASE_URL`, poświadczenia Google OAuth, `CORS_ORIGINS`, czasy ważności |
| TLS | Repozytorium nie konfiguruje TLS (ani we Flasku, ani w `docker-compose.yml`). Ruch produkcyjny należy kierować przez HTTPS, np. z terminacją TLS na reverse proxy, a połączenia do bazy zabezpieczyć zgodnie z infrastrukturą |

### Znane ograniczenia i ryzyka

| Obszar | Ryzyko | Zalecenie |
| --- | --- | --- |
| Tokeny w `localStorage` | XSS w kontekście aplikacji może ujawnić access i refresh tokeny | Minimalizować ryzyko wstrzyknięcia skryptów, ograniczać dostęp do sekretów |
| Limity logowania | Magazyn `memory://` jest lokalny dla procesu | Wspólny backend przez `RATELIMIT_STORAGE_URI` |
| Transport | Brak TLS w konfiguracji repozytorium | HTTPS na reverse proxy, zabezpieczenie połączeń z bazą |
| Sekrety | Awaryjny `SECRET_KEY` developerski | Unikalny, losowy sekret w każdym wdrożeniu |
| Statusy zgłoszeń | Brak macierzy przejść — technik ustawia dowolny status | Świadomie zaakceptować lub dodać walidację przejść w API |

## 8. Najważniejsze endpointy

| Obszar | Endpointy | Dostęp |
| --- | --- | --- |
| Kontrola | `GET /api/health` | Publiczny |
| Konto | `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/login/mfa` | Publiczny |
| Tokeny | `POST /api/auth/refresh`, `POST /api/auth/logout` | Refresh token |
| MFA | `/api/auth/mfa/totp/setup`, `/confirm`, `/disable` | Zalogowany użytkownik |
| Google | `/api/auth/google/start`, `/callback`, `/exchange` | Publiczny przepływ OAuth |
| Profil | `/api/users/me` oraz operacje profilu | Zalogowany użytkownik |
| Zgłoszenia klienta | `/api/tickets` i `/api/tickets/<uuid>` | Klient, tylko własne dane |
| Zgłoszenia technika | `/api/technician/tickets` i `/api/technician/tickets/<uuid>` | Rola technika |

Szczegóły żądań, odpowiedzi i uruchamiania znajdują się w głównym pliku `README.md` repozytorium. Pełny katalog endpointów klienta i technika jest zdefiniowany w `app/api/Client/` oraz `app/api/Technician/`.
