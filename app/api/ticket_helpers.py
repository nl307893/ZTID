from uuid import UUID

from flask import g

from app.models import Comment, Ticket


def current_user_id() -> UUID:
    return UUID(g.current_user["sub"])


def serialize_ticket(ticket: Ticket, include_priority: bool = False) -> dict:
    serialized = {
        "id": str(ticket.id),
        "title": ticket.title,
        "description": ticket.description,
        "category": ticket.category,
        "status": ticket.status,
        "client_name": ticket.client.display_name,
        "technician_name": (
            ticket.technician.display_name if ticket.technician else None
        ),
        "created_at": ticket.created_at,
    }
    if include_priority:
        serialized["priority"] = ticket.priority
    return serialized


def serialize_comment(comment: Comment) -> dict:
    return {
        "id": str(comment.id),
        "content": comment.content,
        "author_name": comment.author.display_name,
        "created_at": comment.created_at,
    }


def validate_comment_content(content: object) -> tuple[str | None, str | None]:
    if not isinstance(content, str):
        return None, "content is required"
    content = content.strip()
    if not content:
        return None, "content cannot be empty"
    if len(content) > 5000:
        return None, "content too long"
    return content, None
