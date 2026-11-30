from alembic import command
from alembic.config import Config
from datetime import datetime, timedelta, UTC
from flask import current_app, g
from sqlalchemy import create_engine, update
from sqlalchemy.orm import Session, sessionmaker
from uuid import UUID

from app.auth.password import hash_password
from app.models import User, UserRole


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
    from sqlalchemy.dialects.postgresql import Insert

    from .models import Metadata, KnownAuthenticators

    session = get_session()
    meta = session.get(Metadata, 1)
    # meta with ID 1 should be initialised by migration
    assert meta is not None

    now = datetime.now(tz=UTC)
    if meta.fido_cmds_last_check + timedelta(days=30) > now:
        return None

    r = requests.get("https://c-mds.fidoalliance.org/")
    data = r.json()
    assert isinstance(data, dict)
    no = data.pop("no")
    if no == meta.fido_cmds_no:
        return None

    authenticators = []
    for aaguid, details in data.items():
        aaguid = UUID(aaguid)
        name: str | None = details["friendlyNames"].get("en-US")
        icon: str | None = details.get("icon", details.get("providerLogoLight"))
        authenticators.append({"aaguid": aaguid, "friendly_name": name, "icon": icon})

    stmt = Insert(KnownAuthenticators).values(authenticators)
    stmt.on_conflict_do_update(
        set_={"friendly_name": stmt.excluded.friendly_name, "icon": stmt.excluded.icon}
    )
    session.execute(stmt)
    session.execute(
        update(Metadata)
        .where(Metadata.id == 1)
        .values(fido_cmds_last_check=now, fido_cmds_no=no)
    )
    session.commit()


def init_app(app) -> None:
    app.teardown_appcontext(close_db)
    if app.config["INIT_DB"]:
        with app.app_context():
            init_db()
            update_authenticators()
