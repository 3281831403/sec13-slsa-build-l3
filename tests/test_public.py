"""Public smoke tests for SLSA provenance admission."""

from __future__ import annotations

import hashlib
import json

import pytest

from slsapro import (
    STAGES,
    check_builder,
    check_invocation,
    check_materials,
    check_subjects,
    judge_policy,
    parse_statement,
    profile,
    run_provenance,
    subject_digest,
)

D1 = "a" * 64
D2 = "b" * 64
D3 = "c" * 64
D4 = "d" * 64
BUILDER = "https://builder.example.com/slsa-l3"
BUILD_TYPE = "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1"
SUBJECT = "dist/app.tar"
SOURCE = "pkg:generic/src@1"
PARAMS = {"workflow": "release.yml", "ref": "refs/tags/v1.0", "sha": D4}


def build_type(value=BUILD_TYPE):
    return value


def subject(name, digest):
    return {"name": name, "digest": {"sha256": digest}}


def params(values=None):
    return dict(PARAMS if values is None else values)


def provenance(
    subjects=None,
    builder=BUILDER,
    build=BUILD_TYPE,
    materials=None,
    external=None,
    internal=None,
    started=10,
    finished=20,
    kind="https://in-toto.io/Statement/v1",
):
    if subjects is None:
        subjects = [subject(SUBJECT, D1)]
    if materials is None:
        materials = [(SOURCE, D2)]
    if external is None:
        external = params()
    if internal is None:
        internal = {"hermetic": True, "isolated": True}
    return {
        "_type": kind,
        "subject": list(subjects),
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": build,
                "externalParameters": dict(external),
                "internalParameters": dict(internal),
                "resolvedDependencies": [
                    {"uri": uri, "digest": {"sha256": digest}} for uri, digest in materials
                ],
            },
            "runDetails": {
                "builder": {"id": builder},
                "metadata": {"startedOn": started, "finishedOn": finished},
            },
        },
    }


def pins(**overrides):
    base = {SOURCE: D2}
    base.update(overrides)
    return base


def rel(value):
    body = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(body).hexdigest()


def chain(document=None, trusted=None, pinned=None, parameters=None):
    state = parse_statement(document or provenance())
    state = check_subjects(state)
    state = check_builder(state, trusted or [BUILDER])
    state = check_materials(state, pinned or pins())
    return check_invocation(state, parameters or params())


def test_profile_statement_type_and_canonical_bytes():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["statement_type"] == "https://in-toto.io/Statement/v1"
    assert front["max_subjects"] == 8 and front["max_materials"] == 12

    item = subject("dist/a.tar", D1)
    raw = b'{"digest":{"sha256":"' + D1.encode("ascii") + b'"},"name":"dist/a.tar"}'
    assert subject_digest(item) == hashlib.sha256(raw).hexdigest()
    assert subject_digest(item) == rel(item)

    for kind in (
        "https://in-toto.io/Statement/v0.2",
        "https://example.com/Statement/v1",
        "https://in-toto.io/Statement/",
    ):
        with pytest.raises(ValueError):
            parse_statement(provenance(kind=kind))


def test_subject_shape_paths_and_duplicates():
    state = check_subjects(parse_statement(provenance()))
    assert state["state"] == "subjects" and state["stages"] == list(STAGES[:2])
    assert [item["name"] for item in state["subjects"]] == [SUBJECT]
    assert state["names"] == [SUBJECT]

    twins = [
        subject("dist/App.tar", D1),
        subject("dist/app.tar", D3),
    ]
    assert len(check_subjects(parse_statement(provenance(subjects=twins)))["subjects"]) == 2

    for bad in (
        [subject(SUBJECT, D1), subject(SUBJECT, D3)],
        [subject("../escape.tar", D1)],
        [subject("/abs.tar", D1)],
        [subject("dir\\file.tar", D1)],
        [subject(SUBJECT, D1.upper())],
        [subject(SUBJECT, D1[:63])],
        [{"name": SUBJECT, "digest": {"sha512": D1}}],
    ):
        with pytest.raises(ValueError):
            check_subjects(parse_statement(provenance(subjects=bad)))


def test_builder_identity_build_type_and_material_pins():
    state = parse_statement(provenance())
    state = check_subjects(state)
    checked = check_builder(state, [BUILDER])
    assert checked["state"] == "builder" and checked["stages"] == list(STAGES[:3])
    assert checked["builderId"] == BUILDER and checked["buildType"] == BUILD_TYPE

    with pytest.raises(ValueError):
        check_builder(state, ["https://builder.example.com/other"])
    with pytest.raises(ValueError):
        check_builder(state, [BUILDER + "/suffix"])
    with pytest.raises(ValueError):
        check_builder(state, "https://builder.example.com/slsa-l3")

    wrong_type = provenance(build="https://example.com/build/v1")
    with pytest.raises(ValueError):
        check_builder(check_subjects(parse_statement(wrong_type)), [BUILDER])

    pinned = pins()
    materials = check_materials(checked, pinned)
    assert materials["state"] == "materials" and materials["stages"] == list(STAGES[:4])
    assert materials["materials"] == pinned

    tail = dict(pinned)
    tail[SOURCE] = pinned[SOURCE][:-1] + ("0" if pinned[SOURCE][-1] != "0" else "1")
    with pytest.raises(ValueError):
        check_materials(checked, tail)
    with pytest.raises(ValueError):
        check_materials(checked, dict(pinned, **{"pkg:generic/extra@1": D2}))
    with pytest.raises(ValueError):
        check_materials(checked, {SOURCE: D2[:32] + "c" * 32})


def test_invocation_parameters_and_hardening_flags():
    materials = check_materials(check_builder(check_subjects(parse_statement(provenance())), [BUILDER]), pins())
    invocation = check_invocation(materials, params())
    assert invocation["state"] == "invocation" and invocation["stages"] == list(STAGES[:5])
    assert invocation["parameters"] == params()
    assert invocation["hermetic"] is True and invocation["isolated"] is True

    missing = params({"workflow": "release.yml", "ref": "refs/tags/v1.0"})
    with pytest.raises(ValueError):
        check_invocation(materials, missing)
    extra = params(dict(params(), channel="beta"))
    with pytest.raises(ValueError):
        check_invocation(materials, extra)
    changed = params(dict(params(), sha=D3))
    with pytest.raises(ValueError):
        check_invocation(materials, changed)

    loose = provenance(internal={"hermetic": False, "isolated": True})
    leaked = check_materials(check_builder(check_subjects(parse_statement(loose)), [BUILDER]), pins())
    with pytest.raises(ValueError):
        check_invocation(leaked, params())
    unisolated = provenance(internal={"hermetic": True, "isolated": False})
    exposed = check_materials(check_builder(check_subjects(parse_statement(unisolated)), [BUILDER]), pins())
    with pytest.raises(ValueError):
        check_invocation(exposed, params())


def test_policy_timeline_and_accepted_verdict():
    state = chain()
    judged = judge_policy(state, "strict", now=20)
    assert judged["state"] == "judged" and judged["stages"] == list(STAGES[:6])
    assert judged["policy"] == "strict"

    backwards = provenance(started=30, finished=10)
    winding = chain(backwards)
    with pytest.raises(ValueError):
        judge_policy(winding, "relaxed", now=100)
    with pytest.raises(ValueError):
        judge_policy(state, "relaxed", now=19)
    assert judge_policy(state, "relaxed", now=20)["policy"] == "relaxed"
    with pytest.raises(ValueError):
        judge_policy(state, "loose", now=20)

    out = run_provenance(provenance(), [BUILDER], pins(), params(), "strict", now=20)
    assert out["state"] == "accepted" and out["stages"] == list(STAGES)
    assert out["subjects"] == [SUBJECT] and out["builderId"] == BUILDER
    assert out["parameters"] == params()
    assert out["digest"] == hashlib.sha256(f"{SUBJECT}={rel(subject(SUBJECT, D1))}".encode("ascii")).hexdigest()

    stale = run_provenance(provenance(), [BUILDER], pins(), params(), "strict", now=19)
    assert stale["state"] == "rejected" and stale["stage"] == "policy"
    assert stale["stages"] == list(STAGES[:6])
    assert stale["subjects"] == [] and stale["digest"] == ""