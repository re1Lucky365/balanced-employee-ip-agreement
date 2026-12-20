import hashlib
import json
from pathlib import Path
from typing import Any


def _canonical_sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def export_quarantine_bundle(
    vault_dir: Path,
    output_dir: Path,
    verify_chain_fn,
) -> dict[str, Any]:
    """Export verified QUARANTINE_RECORD entries into a read-only bundle."""
    ledger_path = vault_dir / "LEDGER.jsonl"
    sidecar_path = vault_dir / "LEDGER.sha256"

    if not ledger_path.is_file() or not sidecar_path.is_file():
        raise FileNotFoundError("Missing LEDGER.jsonl or LEDGER.sha256 in vault")

    # Fail closed if INV-01..INV-06 or hash-chain verification fails
    verify_chain_fn(vault_dir)

    records: list[dict[str, Any]] = []
    with ledger_path.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            entry = json.loads(line)
            if entry.get("record_type") == "QUARANTINE_RECORD":
                entry["_source_line"] = line_no
                records.append(entry)

    output_dir.mkdir(parents=True, exist_ok=False)

    records_bytes = (
        "\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in records)
        + ("\n" if records else "")
    ).encode("utf-8")

    sidecar_snapshot = sidecar_path.read_bytes()
    summary = {
        "vault_dir": str(vault_dir),
        "record_type": "QUARANTINE_RECORD",
        "exported_count": len(records),
        "vault_sidecar_sha256": _canonical_sha256(sidecar_snapshot),
    }
    summary_bytes = (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode("utf-8")

    artifacts = {
        "quarantine_records.jsonl": records_bytes,
        "summary.json": summary_bytes,
        "chain_sidecar.snapshot.json": sidecar_snapshot,
    }

    manifest_lines: list[str] = []
    for filename, content in artifacts.items():
        target = output_dir / filename
        target.write_bytes(content)
        digest = _canonical_sha256(content)
        manifest_lines.append(f"{digest}  {filename}")
        target.chmod(0o440)

    manifest_path = output_dir / "MANIFEST.sha256"
    manifest_bytes = ("\n".join(manifest_lines) + "\n").encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)
    manifest_path.chmod(0o440)
    output_dir.chmod(0o550)

    return summary
import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from src.adpbetty_seal import export_quarantine_bundle


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _seed_vault(vault_dir: Path, entries: list[dict]) -> tuple[Path, Path]:
    vault_dir.mkdir(parents=True, exist_ok=True)
    ledger_path = vault_dir / "LEDGER.jsonl"
    sidecar_path = vault_dir / "LEDGER.sha256"

    lines = [
        json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n"
        for entry in entries
    ]
    raw_ledger = "".join(lines).encode("utf-8")
    ledger_path.write_bytes(raw_ledger)

    sidecar_payload = {
        "ledger": "LEDGER.jsonl",
        "entry_count": len(entries),
        "ledger_sha256": _sha256_bytes(raw_ledger),
    }
    sidecar_path.write_bytes(
        (json.dumps(sidecar_payload, sort_keys=True) + "\n").encode("utf-8")
    )
    return ledger_path, sidecar_path


def _strict_chain_verifier(vault_dir: Path) -> None:
    """Test verifier enforcing LEDGER.sha256 and unbroken seq/parent_sha256 chain."""
    ledger_path = vault_dir / "LEDGER.jsonl"
    sidecar_path = vault_dir / "LEDGER.sha256"

    raw_ledger = ledger_path.read_bytes()
    sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))

    if sidecar["ledger_sha256"] != _sha256_bytes(raw_ledger):
        raise ValueError("INV-05/06 failure: LEDGER.sha256 mismatch")

    prev_hash = "0" * 64
    expected_seq = 1
    for raw_line in raw_ledger.splitlines():
        entry = json.loads(raw_line.decode("utf-8"))
        if entry["seq"] != expected_seq:
            raise ValueError(f"INV-02 failure: bad seq {entry['seq']}")
        if entry["parent_sha256"] != prev_hash:
            raise ValueError(f"INV-03 failure: broken parent_sha256 at seq {expected_seq}")
        prev_hash = entry["entry_sha256"]
        expected_seq += 1


def _sample_entries() -> list[dict]:
    e1_body = {"seq": 1, "record_type": "INGEST_SEAL", "parent_sha256": "0" * 64}
    e1_hash = _sha256_bytes(json.dumps(e1_body, sort_keys=True).encode("utf-8"))
    e1 = {**e1_body, "entry_sha256": e1_hash}

    e2_body = {
        "seq": 2,
        "record_type": "QUARANTINE_RECORD",
        "parent_sha256": e1_hash,
        "incident_id": "inc-2026-12-20-001",
    }
    e2_hash = _sha256_bytes(json.dumps(e2_body, sort_keys=True).encode("utf-8"))
    e2 = {**e2_body, "entry_sha256": e2_hash}
    return [e1, e2]


def test_export_quarantine_bundle_verifies_manifest_and_0440_modes(tmp_path: Path):
    vault_dir = tmp_path / "vault"
    out_dir = tmp_path / "exports" / "bundle-001"
    entries = _sample_entries()
    ledger_path, sidecar_path = _seed_vault(vault_dir, entries)
    before_ledger = ledger_path.read_bytes()
    before_sidecar = sidecar_path.read_bytes()

    summary = export_quarantine_bundle(vault_dir, out_dir, _strict_chain_verifier)

    assert summary["exported_count"] == 1
    assert summary["record_type"] == "QUARANTINE_RECORD"

    # Vault must remain unmutated by read-only export
    assert ledger_path.read_bytes() == before_ledger
    assert sidecar_path.read_bytes() == before_sidecar

    expected_files = [
        "quarantine_records.jsonl",
        "summary.json",
        "chain_sidecar.snapshot.json",
        "MANIFEST.sha256",
    ]
    for name in expected_files:
        path = out_dir / name
        assert path.is_file()
        mode = stat.S_IMODE(path.stat().st_mode)
        assert mode == 0o440, f"{name} expected 0o440, got {oct(mode)}"

    # Verify MANIFEST.sha256 digests match exported artifacts
    manifest_lines = (out_dir / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
    assert len(manifest_lines) == 3
    for line in manifest_lines:
        digest, filename = line.split("  ", maxsplit=1)
        assert _sha256_bytes((out_dir / filename).read_bytes()) == digest

    exported_records = [
        json.loads(line)
        for line in (out_dir / "quarantine_records.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    assert len(exported_records) == 1
    assert exported_records[0]["_source_line"] == 2
    assert exported_records[0]["incident_id"] == "inc-2026-12-20-001"


def test_export_empty_quarantine_ledger_still_writes_manifest_and_0440(tmp_path: Path):
    vault_dir = tmp_path / "vault"
    out_dir = tmp_path / "exports" / "bundle-empty"
    entries = [
        {
            "seq": 1,
            "record_type": "INGEST_SEAL",
            "parent_sha256": "0" * 64,
            "entry_sha256": "a" * 64,
        }
    ]
    _seed_vault(vault_dir, entries)

    summary = export_quarantine_bundle(vault_dir, out_dir, _strict_chain_verifier)

    assert summary["exported_count"] == 0
    assert (out_dir / "quarantine_records.jsonl").read_bytes() == b""
    assert (out_dir / "MANIFEST.sha256").is_file()

    for name in (
        "quarantine_records.jsonl",
        "summary.json",
        "chain_sidecar.snapshot.json",
        "MANIFEST.sha256",
    ):
        mode = stat.S_IMODE((out_dir / name).stat().st_mode)
        assert mode == 0o440


@pytest.mark.parametrize("mutation_mode", ["ledger_tamper", "sidecar_mismatch", "broken_chain"])
def test_export_fails_closed_on_tampered_vault(tmp_path: Path, mutation_mode: str):
    vault_dir = tmp_path / "vault"
    out_dir = tmp_path / "exports" / f"bundle-{mutation_mode}"
    entries = _sample_entries()
    ledger_path, sidecar_path = _seed_vault(vault_dir, entries)

    if mutation_mode == "ledger_tamper":
        tampered = ledger_path.read_text(encoding="utf-8").replace(
            "inc-2026-12-20-001", "inc-tampered"
        )
        ledger_path.write_text(tampered, encoding="utf-8")
    elif mutation_mode == "sidecar_mismatch":
        sidecar_path.write_text(
            json.dumps({"ledger": "LEDGER.jsonl", "entry_count": 2, "ledger_sha256": "f" * 64})
            + "\n",
            encoding="utf-8",
        )
    elif mutation_mode == "broken_chain":
        bad_entries = [
            entries[0],
            {**entries[1], "parent_sha256": "0" * 64},
        ]
        _seed_vault(vault_dir, bad_entries)

    with pytest.raises(ValueError):
        export_quarantine_bundle(vault_dir, out_dir, _strict_chain_verifier)

    # Failed export must not leave a partial bundle directory
    assert not out_dir.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_export_rejects_existing_output_dir(tmp_path: Path):
    vault_dir = tmp_path / "vault"
    out_dir = tmp_path / "exports" / "bundle-exists"
    _seed_vault(vault_dir, _sample_entries())
    out_dir.mkdir(parents=True)

    with pytest.raises(FileExistsError):
        export_quarantine_bundle(vault_dir, out_dir, _strict_chain_verifier)

# Balanced Employee IP Agreement (BEIPA)

[BEIPA](Balanced_Employee_IP_Agreement.md) takes a balanced approach to assigning control of intellectual property (IP) created by an employee. The company gets exclusive control of IP created in the scope of an employee's job. The employee maintains exclusive control of IP created outside of their job and not related to the company's business. For IP created outside of an employee's job but related to the company's business, the employee maintains ownership and the company gets a non-exclusive and unlimited license. A company using BEIPA doesn't try to claim control of an employee's free time knowledge production, nor does it try to extend company control past the period of employment. Think of BEIPA as a commitment to employee autonomy and "work-life balance" – for the mind.

BEIPA was started as a reusable version of GitHub's employee IP agreement. Your company can use BEIPA too, and modify it as needed. If you'd like to help improve BEIPA for everyone, file an issue or make a pull request. While aiming to maintain the same "balanced" policy, we're keen to see feedback and suggestions for improving BEIPA and associated documentation. Please read our [contributing guidelines and instructions](CONTRIBUTING.md).

Contributors to this project are not your lawyers and nothing in this repository is legal advice. See extended [disclaimer](#disclaimer) below.

PDF, ODT, and DOCX copies of BEIPA are [available for download](https://github.com/github/balanced-employee-ip-agreement/releases/latest).

## FAQ

### Why are employee IP agreements deemed necessary by employers?

In the United States, without an express agreement employers usually own [works subject to copyright](https://www.copyright.gov/circs/circ09.pdf) and have a ["shop right" to use inventions](https://scholars.law.unlv.edu/cgi/viewcontent.cgi?article=1251&context=nlj#page=2). With an express agreement, employers can obtain lower risk, more certainty, and more control over more IP in more situations – so it's easy to understand that robust IP agreements with employees (and contractors) are necessary. But it's possible for IP agreements to go too far...

### How does BEIPA differ from other employee IP agreements?

Many employee IP agreements are very generous – to employers. To the extent [allowable by law](#in-what-jurisdictions-is-beipa-applicable), employers get control over everything employees create while employed, 24/7, over work created before their employment, and sometimes even to gain control over what former employees create through "non-compete" terms. For an overview, see _[The New Cognitive Property: Human Capital Law and the Reach of Intellectual Property](https://ssrn.com/abstract=2517604)_.

BEIPA only claims _exclusive control_ of what the employee creates during the period of employment and within the scope of their job, and _non-exclusive freedom to use_ other creations relating to the company's business. There surely are many other approaches to relatively "balanced" employee IP policy. We encourage progressive companies and workers to share their [agreements and lessons](#what-are-some-other-relatively-balanced-approaches).

### Why would an employer want to use BEIPA?

Your best employees are creative all of the time. BEIPA is good for recruitment, retention, and motivation – just like other practices and policies that authentically promote work-life balance and autonomy:

* Employees who feel they need to look over their shoulder and hide personal projects are demotivated and set up for conflict.
* You don't want to push out employees who feel they need to leave in order to work on a personal project.
* You don't want to keep employees who are staying only because they're uncertain whether they have the rights needed to leave and work on a side project full time.
* You want to encourage employee learning through creation and contributions to their communities (e.g., through open source), unhindered by need for employer permission.
* Controlling employee side projects does not contribute to revenue or profit.
* Having a non-exclusive license to employee IP _related to the business_ maximizes benefit from employees' 24/7 creativity without the above downsides.

### Why would an employee want to use BEIPA?

You don't want to have to look over your shoulder or hide, feel forced into staying or leaving, or discouraged from learning and contributing with free time projects, because the employer may be claiming to own your creations. You can know that your employer has made an authentic commitment to (at least) one aspect of work-life balance.

### Why is BEIPA good for innovation? For society?

We know that societies and industries prosper when there is clear and fair (thus efficient and legitimate) property ownership and high labor autonomy and mobility. Employer control of all IP created by employees, even created during free time and not related to the business, sets up conflict, is perceived as unfair, and has employees and their ideas trapped. The effects of such control projected into the future (or not) has been well [studied](https://webdoc.sub.gwdg.de/ebook/serien/lm/DRUIDwp/10-02.pdf): the non-enforceability of non-compete agreements in California is one of the key advantages Silicon Valley has had over other regions, where employees have to wait years to strike out on their own.

Broad adoption of BEIPA should have similar beneficial effects for the communities and industries in which BEIPA is adopted.

### What does BEIPA mean for open source?

BEIPA makes it clear that an employee can contribute to open source projects in their free time, without needing employer permission. But BEIPA is not specific to open source: An employee can also work on a closed source project in their spare time, and own it. BEIPA controls when an employer owns IP created during a period of employment, and when an employee does (and when the employer gets a non-exclusive and unlimited license). Open source adds another dimension, permission to *anyone* to use a knowledge product (e.g., software), subject to at most very limited conditions concerning provenance and sharing.

The IP owner of a knowledge product can decide to release the product as open source, whether the owner is an employer or employee, but doesn't have to. So BEIPA is mostly orthogonal to open source, but it will probably result in somewhat more open source developed by employees, simply because it removes a barrier or uncertainty around doing so.

A different employee IP agreement *could* stipulate that all IP created by the employee will be released as open source. That's not what BEIPA does, but if you know of such an agreement used in the wild, we'd love to hear about it (and about other more esoteric employer/employee balanced or generous to the public employee IP agreements, perhaps involving joint ownership).

### What does BEIPA mean for patents?

BEIPA covers all forms of IP. A BEIPA covered employee can file a patent on work outside of the scope of their employment, and the employee would own it (if it is related to the employer's business, the employer automatically gets a non-exclusive license).

If employer and employee have particular patent objectives, they could be spelled out in a different or complementary IP agreement or other policy. One example of such an agreement is the [Innovator's Patent Agreement](https://github.com/twitter/innovators-patent-agreement) from Twitter, a commitment from a company to its employees that the company will not use patents in offensive litigation without the permission of the inventors. Other pertinent policy choices include participation in anti-troll and non-aggression networks such as [LOT](https://lotnet.com/) and [OIN](https://www.openinventionnetwork.com/), as well as contributing to open source projects.

### In what jurisdictions is BEIPA applicable?

BEIPA was initially written for the United States. Version 2.0 also incorporates language necessary for use in Germany. Feedback on making it more useful in any jurisdiction is most [welcome](CONTRIBUTING.md).

Even within the United States, limits on employer ability to claim *all* employee-created IP vary. In [California](https://leginfo.legislature.ca.gov/faces/codes_displayText.xhtml?division=3.&chapter=2.&lawCode=LAB&article=3.5.) the main difference made by BEIPA is that IP developed with company equipment or relating to the company's business, but in an employee's free time and which the employee is not involved in as an employee, is not owned by the company (but the company does get a non-exclusive and unlimited license if the IP relates to the company's business). This recognizes that from the employee perspective, segregating one's life activities based on ownership of devices at hand or relatedness to an employer's potentially vast range of business that an individual employee is not involved with as an employee imposes significant cognitive overhead and often doesn't happen in practice, whatever agreements state. It also recognizes from the employer's perspective that the employer has a real interest in being able to use any IP created during an employee's term of employment that is related to their business (note this expands and makes explicit the traditional "shop right" to use in lieu of demanding exclusive control). In some states with less employee-friendly law, BEIPA makes a bigger difference relative to the maximum employer control allowable by law often baked into employee IP agreements.

See [Laws Concerning Employment Agreements and Intellectual Property Assignment](Employee_IP_Laws.md) for a collection of some laws regulating employee IP agreements. Some of these may be helpful information for or even required notifications to covered employees. Currently only U.S. state laws are included. Contributions to coverage of other jurisdictions are welcome.

### Can I use BEIPA?

From an IP (copyright) perspective, the agreement is dedicated to the public domain (see [license](#license) below), so the answer is yes. But please be reminded that it is offered without warranty (see [disclaimer](#disclaimer) below).

### How is BEIPA pronounced?

In English, think Beijing. Say Bay-pa.

In other languages, use the natural pronunciation based in the spelling.

### What are some other relatively balanced approaches?

#### Employer

Defaults matter _a lot_, but clear and well-executed processes that allow employees to own personal projects or contribute to open source can also contribute significantly to balance. A [Model IP/OSS Policy](https://processmechanics.com/2015/07/22/a-model-ip-and-open-source-contribution-policy/) documents such processes in an employee IP agreement, based on practice at Rackspace. Google has publicly documented some of their processes for [personal project ownership](https://opensource.google.com/docs/iarc/) and [releasing open source](https://opensource.google.com/docs/releasing/).

#### Employee

[ContractPatch](https://sfconservancy.org/contractpatch/), information about negotiating employment agreements for open source developers.

#### Public Policy

Various U.S. states are considering [non-compete reform](https://obamawhitehouse.archives.gov/the-press-office/2016/10/25/fact-sheet-obama-administration-announces-new-steps-spur-competition), tracked at [Fair Competition Law](https://www.faircompetitionlaw.com/).

## Acknowledgements

[@hoolio](https://github.com/hoolio), [@jessephus](https://github.com/jessephus), and [@talniv](https://github.com/talniv), with feedback from GitHub employees and external counsel, created GitHub's employee IP agreement, which BEIPA makes reusable.

## Disclaimer

GitHub, Inc. is not a law firm and does not offer legal advice. GitHub, Inc. and contributors to BEIPA offer no warranty of any kind and disclaim all forms of liability for BEIPA. Consult with your own attorney before using BEIPA.

## License

Dedicated to the public domain under [CC0-1.0](LICENSE.md) by GitHub, Inc. and contributors.

Note that CC0-1.0 does not grant any trademark permissions.

### Norms

If you adapt BEIPA's text for your company's use other than by replacing bracketed `[]` fields, please change its name or state that you've changed the agreement so its no longer BEIPA. If you wish to attribute BEIPA, a [link](https://github.com/github/balanced-employee-ip-agreement) to its repository would be nice. If you'd like to tell us about how you've used BEIPA, or give us feedback, [please do](https://github.com/github/balanced-employee-ip-agreement/blob/main/CONTRIBUTING.md#help-wanted).
