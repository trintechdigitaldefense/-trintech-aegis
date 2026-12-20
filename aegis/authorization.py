"""Authorization readiness checks. A passing checklist is not legal advice or permission by itself."""
REQUIRED = ("written_authorization","nda","authority_to_access","target","scope","testing_window","rate_limits","emergency_contact")
def assess(record):
    missing=[key for key in REQUIRED if not record.get(key)]
    return {"ready_for_human_review":not missing,"missing":missing,
      "notice":"This checklist does not validate signatures, legal authority, ownership, or scope. A human must verify every document before any engagement."}
