"""Public verification formatting with history and registrant visibility."""

from typing import Any

from sqlalchemy.orm import Session

from origintrace import service, versions
from origintrace.core.verify import OUTCOME_EXACT_MATCH

LIMITATIONS: list[str] = [
    "An exact match means the file is identical to one that was registered. "
    "It does not confirm the content is true or authentic.",
    "No match does not mean a file is fake. "
    "It may simply never have been registered.",
    "Version relationships are declared by whoever registered them. "
    "OriginTrace does not detect edits that were never registered.",
]


def verify_hash_with_history(
    session: Session, file_sha256: str, public_registrant: str
) -> dict[str, Any]:
    """Verify a SHA-256 hash against stored records and attach chain history."""
    report = service.verify_file_hash(session, file_sha256)
    any_broken_history = False

    for match in report["matches"]:
        if (
            match["result"]["outcome"] == OUTCOME_EXACT_MATCH
            and match["record_id"] is not None
        ):
            chain_result = versions.verify_record_chain(
                session, match["record_id"]
            )
            match["result"]["chain_valid"] = chain_result.chain_valid
            history_dict = chain_result.to_dict()
            if public_registrant == "hide":
                for link in history_dict["links"]:
                    link["registered_by"] = None
            match["history"] = history_dict
            if not chain_result.chain_valid:
                any_broken_history = True
        else:
            match["history"] = None

        if public_registrant == "hide":
            match["registered_by"] = None

    if any_broken_history:
        report["messages"].append(
            "A matching record was found, but its recorded version history "
            "failed verification. The file itself matches, but do not rely on "
            "its documented history."
        )

    report["limitations"] = list(LIMITATIONS)
    return report
