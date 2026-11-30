from alembic import command
from alembic.config import Config
from datetime import datetime, timedelta, UTC
from flask import current_app, g
from sqlalchemy import Insert, create_engine, update
from sqlalchemy.orm import Session, sessionmaker
from uuid import UUID

from app.auth.password import hash_password
from app.models import User, UserRole
from app.models.webauthn import KnownAuthenticators


def _sqlalchemy_url(database_url: str) -> str:
    if database_url.startswith("postgresql://"):
        return database_url.replace("postgresql://", "postgresql+psycopg://", 1)
    return database_url


def get_db() -> Session:
    return get_session()


def get_session() -> Session:
    if "db_session" not in g:
        engine = create_engine(_sqlalchemy_url(current_app.config["DATABASE_URL"]))
        g.db_engine = engine
        g.db_session = sessionmaker(bind=engine, expire_on_commit=False)()
    return g.db_session


def close_db(_error: BaseException | None = None) -> None:
    session = g.pop("db_session", None)
    if session is not None:
        session.close()
    engine = g.pop("db_engine", None)
    if engine is not None:
        engine.dispose()


def init_db() -> None:
    alembic_config = Config(str(current_app.config["ALEMBIC_CONFIG"]))
    engine = create_engine(_sqlalchemy_url(current_app.config["DATABASE_URL"]))

    try:
        with engine.begin() as connection:
            alembic_config.attributes["connection"] = connection
            command.upgrade(alembic_config, "head")
    finally:
        engine.dispose()


def create_user(email: str, password: str) -> UUID:
    user = User(
        email=email,
        password_hash=hash_password(password),
        role=UserRole.CLIENT,
    )
    session = get_session()
    session.add(user)
    session.commit()
    return user.id


def update_authenticators() -> None:
    import requests
    import json
    import os
    from sqlalchemy.dialects.postgresql import Insert
    from .models import Metadata, KnownAuthenticators

    session = get_session()
    meta = session.get(Metadata, 1)
    if meta is None:
        meta = Metadata(
            id=1,
            fido_cmds_last_check=datetime.min.replace(tzinfo=UTC),
            fido_cmds_no=0
        )
        session.add(meta)
        session.commit()

    now = datetime.now(tz=UTC)
    if meta.fido_cmds_last_check + timedelta(days=30) > now:
        return None

    cache_file = os.path.join(current_app.instance_path, "fido_cache.json")
    os.makedirs(os.path.dirname(cache_file), exist_ok=True)

    headers = {"Accept": "application/json", "User-Agent": "Mozilla/5.0"}
    data = None

    try:
        r = requests.get("https://c-mds.fidoalliance.org/", headers=headers, timeout=15)
        
        if r.status_code == 200:
            data = r.json()
            with open(cache_file, "w", encoding="utf-8") as f:
                json.dump(data, f)
            print("Pomyślnie pobrano i zbuforowano nowe dane FIDO MDS.")
            
        elif r.status_code == 429:
            print("Ostrzeżenie: FIDO MDS zwrócił HTTP 429 (Too Many Requests). Ładuję dane z pliku lokalnego...")
            if os.path.exists(cache_file):
                with open(cache_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
            else:
                print("Błąd: Brak pliku cache z danymi FIDO, a serwer zablokował zapytanie (429).")
                return None
        else:
            print(f"Ostrzeżenie: FIDO MDS zwrócił kod {r.status_code}. Próbuję użyć cache...")
            if os.path.exists(cache_file):
                with open(cache_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
            else:
                return None

    except (requests.RequestException, ValueError) as e:
        print(f"Błąd sieci/sieciowy: {e}. Próbuję wczytać dane z pliku lokalnego...")
        if os.path.exists(cache_file):
            with open(cache_file, "r", encoding="utf-8") as f:
                data = json.load(f)
        else:
            print("Błąd: Brak internetu i brak pliku cache.")
            return None

    if not isinstance(data, dict):
        return None

    no = data.pop("no", None)
    if no is not None and no == meta.fido_cmds_no:
        return None

    authenticators = []
    for aaguid, details in data.items():
        try:
            aaguid = UUID(aaguid)
            name: str | None = details.get("friendlyNames", {}).get("en-US")
            icon: str | None = details.get("icon", details.get("providerLogoLight"))
            authenticators.append({"aaguid": aaguid, "friendly_name": name, "icon": icon})
        except Exception:
            continue

    if authenticators:
        stmt = Insert(KnownAuthenticators).values(authenticators)
        stmt = stmt.on_conflict_do_update(
            index_elements=["aaguid"],
            set_={"friendly_name": stmt.excluded.friendly_name, "icon": stmt.excluded.icon}
        )
        session.execute(stmt)

    session.execute(
        update(Metadata)
        .where(Metadata.id == 1)
        .values(fido_cmds_last_check=now, fido_cmds_no=no if no is not None else meta.fido_cmds_no)
    )
    session.commit()


def init_app(app) -> None:
    app.teardown_appcontext(close_db)
    if app.config["INIT_DB"]:
        with app.app_context():
            init_db()
            if not app.testing:
                update_authenticators()
