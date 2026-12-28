"""
cases.py
--------
Case Management - the piece that turns "here's a pile of alerts" into an
actual SOC workflow. An analyst opens a case (INC-001, INC-002...),
attaches evidence (existing alerts/logs or free-text notes), logs
investigation notes as they work it, and records a resolution when done.

Cases are independent of alerts - an alert doesn't have to have a case,
and a case can reference multiple alerts as evidence. This mirrors how
real case management works (a phishing campaign might span 20 alerts,
one case ties them together).

RBAC: everyone logged in can view cases (read-only for Viewers).
Creating cases, changing status/priority/assignment, and adding
notes/evidence requires Analyst role or above - same tier as alert
triage and SOAR approval elsewhere in this app.
"""

from datetime import datetime
from flask import Blueprint, request, jsonify, render_template, session

import database as db
import auth

bp = Blueprint("cases", __name__)

VALID_STATUSES = ("Open", "In Progress", "Resolved", "Closed")
VALID_PRIORITIES = ("Low", "Medium", "High", "Critical")
VALID_EVIDENCE_TYPES = ("alert", "log", "note")


def _text_fields(*names):
    """The JSON object of this request, or None if it isn't one or a field that
    must be text is something else."""
    data = request.get_json(silent=True)
    data = {} if data is None else data
    if isinstance(data, dict) and all(isinstance(data.get(n), (str, type(None))) for n in names):
        return data
    return None


BAD_FIELDS = "Expected a JSON object whose fields are text."


@bp.route("/cases")
@auth.login_required
def cases_page():
    return render_template("cases.html")


@bp.route("/cases/<case_number>")
@auth.login_required
def case_detail_page(case_number):
    return render_template("case_detail.html", case_number=case_number)


@bp.route("/api/cases")
@auth.login_required
def api_list_cases():
    rows = db.list_cases(
        status=request.args.get("status") or None,
        priority=request.args.get("priority") or None,
        assigned_to=request.args.get("assigned_to") or None,
    )
    return jsonify(rows)


@bp.route("/api/cases", methods=["POST"])
@auth.role_required("Analyst")
def api_create_case():
    data = _text_fields("title", "description", "priority", "assigned_to")
    if data is None:
        return jsonify({"error": BAD_FIELDS}), 400
    title = (data.get("title") or "").strip()
    if not title:
        return jsonify({"error": "Title is required."}), 400
    priority = data.get("priority") or "Medium"
    if priority not in VALID_PRIORITIES:
        return jsonify({"error": f"Priority must be one of: {', '.join(VALID_PRIORITIES)}"}), 400

    case_id, case_number = db.create_case(
        title=title,
        description=(data.get("description") or "").strip(),
        priority=priority,
        assigned_to=data.get("assigned_to") or None,
        created_by=session.get("username", "unknown"),
    )
    return jsonify({"ok": True, "case_id": case_id, "case_number": case_number})


@bp.route("/api/cases/<case_number>")
@auth.login_required
def api_get_case(case_number):
    case = db.get_case(case_number)
    if not case:
        return jsonify({"error": "Case not found."}), 404
    return jsonify({
        "case": case,
        "notes": db.list_case_notes(case["id"]),
        "evidence": db.list_case_evidence(case["id"]),
    })


@bp.route("/api/cases/<case_number>/update", methods=["POST"])
@auth.role_required("Analyst")
def api_update_case(case_number):
    case = db.get_case(case_number)
    if not case:
        return jsonify({"error": "Case not found."}), 404

    data = _text_fields("status", "priority", "assigned_to", "resolution")
    if data is None:
        return jsonify({"error": BAD_FIELDS}), 400
    fields = {}

    if "status" in data:
        if data["status"] not in VALID_STATUSES:
            return jsonify({"error": f"Status must be one of: {', '.join(VALID_STATUSES)}"}), 400
        fields["status"] = data["status"]
    if "priority" in data:
        if data["priority"] not in VALID_PRIORITIES:
            return jsonify({"error": f"Priority must be one of: {', '.join(VALID_PRIORITIES)}"}), 400
        fields["priority"] = data["priority"]
    if "assigned_to" in data:
        fields["assigned_to"] = data["assigned_to"] or None
    if "resolution" in data:
        fields["resolution"] = data["resolution"]

    if not fields:
        return jsonify({"error": "No valid fields to update."}), 400

    db.update_case(case["id"], fields)
    # Who closed a case, and with which verdict, must be visible afterwards.
    changes = [f"{name.replace('_', ' ').capitalize()}: {case[name] or '-'} -> {value or '-'}."
               for name, value in fields.items() if (value or None) != (case[name] or None)]
    if changes:
        db.add_case_note(case["id"], " ".join(changes), session.get("username", "unknown"))
    return jsonify({"ok": True})


@bp.route("/api/cases/<case_number>/notes", methods=["POST"])
@auth.role_required("Analyst")
def api_add_note(case_number):
    case = db.get_case(case_number)
    if not case:
        return jsonify({"error": "Case not found."}), 404
    data = _text_fields("note_text")
    if data is None:
        return jsonify({"error": BAD_FIELDS}), 400
    note_text = (data.get("note_text") or "").strip()
    if not note_text:
        return jsonify({"error": "Note text is required."}), 400
    db.add_case_note(case["id"], note_text, session.get("username", "unknown"))
    return jsonify({"ok": True})


@bp.route("/api/cases/<case_number>/evidence", methods=["POST"])
@auth.role_required("Analyst")
def api_add_evidence(case_number):
    case = db.get_case(case_number)
    if not case:
        return jsonify({"error": "Case not found."}), 404

    data = _text_fields("evidence_type", "description")
    if data is None:
        return jsonify({"error": BAD_FIELDS}), 400
    evidence_type = data.get("evidence_type") or "note"
    if evidence_type not in VALID_EVIDENCE_TYPES:
        return jsonify({"error": f"evidence_type must be one of: {', '.join(VALID_EVIDENCE_TYPES)}"}), 400
    description = (data.get("description") or "").strip()
    if not description:
        return jsonify({"error": "Evidence description is required."}), 400

    reference_id = data.get("reference_id") or None
    # If attaching an existing alert or log as evidence, pull its details into
    # the description automatically so the case is self-contained and readable
    # without needing to cross-reference the other tables separately.
    if evidence_type in ("alert", "log") and reference_id:
        number = str(reference_id)
        found = db.get_case_reference(evidence_type, int(number)) if number.isdigit() and len(number) < 19 else None
        if not found:
            return jsonify({"error": f"There is no {evidence_type} with the number {number[:40]}."}), 400
        reference_id = found["id"]
        details = f"user={found.get('related_user') or found.get('user') or '-'}, " \
                  f"ip={found.get('related_ip') or found.get('source_ip') or '-'}"
        if evidence_type == "alert":
            description += (f" — Alert #{found['id']}: {found['rule_name']} "
                            f"({found['severity']}, {found['timestamp']}, {details})")
        else:
            description += (f" — Log #{found['id']}: {found['source']} {found['event_type']} "
                            f"({found['timestamp']}, host={found['host'] or '-'}, {details}): {found['message']}")

    db.add_case_evidence(case["id"], evidence_type, reference_id, description, session.get("username", "unknown"))
    return jsonify({"ok": True})


@bp.route("/api/cases/assignable-users")
@auth.login_required
def api_assignable_users():
    """Just usernames, for populating the 'Assigned to' dropdown - not the
    full user objects (no need to expose roles/created dates here)."""
    users = db.list_users()
    return jsonify([u["username"] for u in users])
