"""SLSA provenance v1 admission: builder trust, materials, parameters and level."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid slsa provenance"
STAGES = ("statement", "subjects", "builder", "materials", "invocation", "policy", "verdict")
POLICIES = ("strict", "relaxed")
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
BUILD_TYPES = (
    "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
    "https://slsa-framework.github.io/github-actions-buildtypes/container/v1",
)
DIGEST_ALGS = ("sha256",)
DEFAULT_POLICY = "strict"
MAX_SUBJECTS = 8
MAX_MATERIALS = 12
MAX_NAME = 96
MAX_URI = 96
MAX_PARAM = 64
MAX_CLOCK = 10**10
STATEMENT_FIELDS = ("_type", "subject", "predicateType", "predicate")
PREDICATE_FIELDS = ("buildDefinition", "runDetails")
DEFINITION_FIELDS = ("buildType", "externalParameters", "internalParameters", "resolvedDependencies")
DETAIL_FIELDS = ("builder", "metadata")


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hexid(value, width=64):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in "0123456789abcdef" for char in value):
        raise ValueError(ERROR)
    return value


def _path(value):
    text = _text(value, MAX_NAME)
    if text.startswith(("/", "\\")) or "\\" in text or ".." in text:
        raise ValueError(ERROR)
    return text


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError(ERROR)
    out = {}
    for key in keys:
        out[key] = _text(value[key], MAX_PARAM)
    return out


def profile():
    """Report the accepted statement types and budgets."""
    return {
        "policy": DEFAULT_POLICY,
        "policies": list(POLICIES),
        "statement_type": STATEMENT_TYPE,
        "predicate_type": PREDICATE_TYPE,
        "build_types": list(BUILD_TYPES),
        "max_subjects": MAX_SUBJECTS,
        "max_materials": MAX_MATERIALS,
        "stages": list(STAGES),
    }


def _canonical_subject(subject):
    """Serialize the signed part of one subject into canonical bytes."""
    return json.dumps(subject, sort_keys=True, separators=(",", ":")).encode("ascii")


def subject_digest(subject):
    """Digest one normalized subject over its canonical bytes."""
    if not isinstance(subject, dict) or set(subject) != {"name", "digest"}:
        raise ValueError(ERROR)
    return hashlib.sha256(_canonical_subject(subject)).hexdigest()


def parse_statement(document):
    """Validate the statement envelope and the predicate skeleton."""
    if not isinstance(document, dict) or set(document) != set(STATEMENT_FIELDS):
        raise ValueError(ERROR)
    if document["_type"] != STATEMENT_TYPE:
        raise ValueError(ERROR)
    if document["predicateType"] != PREDICATE_TYPE:
        raise ValueError(ERROR)
    subjects = document["subject"]
    if not isinstance(subjects, list) or not 1 <= len(subjects) <= MAX_SUBJECTS:
        raise ValueError(ERROR)
    predicate = document["predicate"]
    if not isinstance(predicate, dict) or set(predicate) != set(PREDICATE_FIELDS):
        raise ValueError(ERROR)
    definition = predicate["buildDefinition"]
    if not isinstance(definition, dict) or set(definition) != set(DEFINITION_FIELDS):
        raise ValueError(ERROR)
    details = predicate["runDetails"]
    if not isinstance(details, dict) or set(details) != set(DETAIL_FIELDS):
        raise ValueError(ERROR)
    metadata = details["metadata"]
    if not isinstance(metadata, dict) or set(metadata) != {"startedOn", "finishedOn"}:
        raise ValueError(ERROR)
    started = _count(metadata["startedOn"], 0, MAX_CLOCK)
    finished = _count(metadata["finishedOn"], 0, MAX_CLOCK)
    return {
        "state": "statement",
        "stage": "statement",
        "stages": list(STAGES[:1]),
        "raw_subjects": list(subjects),
        "definition": definition,
        "builder": details["builder"],
        "startedOn": started,
        "finishedOn": finished,
    }


def _subject(entry):
    if not isinstance(entry, dict) or set(entry) != {"name", "digest"}:
        raise ValueError(ERROR)
    name = _path(entry["name"])
    digest = entry["digest"]
    if not isinstance(digest, dict) or set(digest) != set(DIGEST_ALGS):
        raise ValueError(ERROR)
    return {"name": name, "digest": {"sha256": _hexid(digest["sha256"])}}


def check_subjects(state):
    """Normalize subjects and reject duplicate artifact names."""
    if state.get("state") != "statement":
        return state
    subjects = []
    names = []
    for entry in state["raw_subjects"]:
        subject = _subject(entry)
        name = subject["name"]
        if name in names:
            raise ValueError(ERROR)
        names.append(name)
        subjects.append(subject)
    subjects.sort(key=lambda item: item["name"])
    return {
        "state": "subjects",
        "stage": "subjects",
        "stages": list(STAGES[:2]),
        "subjects": subjects,
        "names": sorted(names),
        "definition": state["definition"],
        "builder": state["builder"],
        "startedOn": state["startedOn"],
        "finishedOn": state["finishedOn"],
    }


def check_builder(state, trusted):
    """Match the builder identity and build type against the guardrails."""
    if state.get("state") != "subjects":
        return state
    if isinstance(trusted, str) or not isinstance(trusted, (list, tuple)) or not trusted:
        raise ValueError(ERROR)
    allowed = []
    for item in trusted:
        allowed.append(_text(item, MAX_URI))
    builder = state["builder"]
    if not isinstance(builder, dict) or set(builder) != {"id"}:
        raise ValueError(ERROR)
    builder_id = _text(builder["id"], MAX_URI)
    if builder_id not in allowed:
        raise ValueError(ERROR)
    build_type = state["definition"]["buildType"]
    if not isinstance(build_type, str) or build_type not in BUILD_TYPES:
        raise ValueError(ERROR)
    return {
        "state": "builder",
        "stage": "builder",
        "stages": list(STAGES[:3]),
        "subjects": state["subjects"],
        "builderId": builder_id,
        "buildType": build_type,
        "definition": state["definition"],
        "startedOn": state["startedOn"],
        "finishedOn": state["finishedOn"],
    }


def check_materials(state, pinned):
    """Require resolved dependencies to match the pinned uris and digests."""
    if state.get("state") != "builder":
        return state
    if not isinstance(pinned, dict) or not pinned:
        raise ValueError(ERROR)
    pinned_digests = {}
    for uri, digest in pinned.items():
        pinned_digests[_text(uri, MAX_URI)] = _hexid(digest)
    entries = state["definition"]["resolvedDependencies"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_MATERIALS:
        raise ValueError(ERROR)
    observed = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"uri", "digest"}:
            raise ValueError(ERROR)
        uri = _text(entry["uri"], MAX_URI)
        if uri in observed:
            raise ValueError(ERROR)
        digest = entry["digest"]
        if not isinstance(digest, dict) or set(digest) != set(DIGEST_ALGS):
            raise ValueError(ERROR)
        observed[uri] = _hexid(digest["sha256"])
    if set(observed) != set(pinned_digests):
        raise ValueError(ERROR)
    for uri, digest in observed.items():
        if digest != pinned_digests[uri]:
            raise ValueError(ERROR)
    return {
        "state": "materials",
        "stage": "materials",
        "stages": list(STAGES[:4]),
        "subjects": state["subjects"],
        "builderId": state["builderId"],
        "buildType": state["buildType"],
        "materials": {uri: observed[uri] for uri in sorted(observed)},
        "externalParameters": state["definition"]["externalParameters"],
        "internalParameters": state["definition"]["internalParameters"],
        "startedOn": state["startedOn"],
        "finishedOn": state["finishedOn"],
    }


def check_invocation(state, parameters):
    """Require the external parameters to equal the declared mapping."""
    if state.get("state") != "materials":
        return state
    if not isinstance(parameters, dict):
        raise ValueError(ERROR)
    expected = _mapping(parameters, sorted(parameters))
    external = state["externalParameters"]
    if not isinstance(external, dict):
        raise ValueError(ERROR)
    declared = {key: _text(value, MAX_PARAM) for key, value in external.items()}
    if set(declared) != set(expected):
        raise ValueError(ERROR)
    for key, value in expected.items():
        if declared[key] != value:
            raise ValueError(ERROR)
    internal = state["internalParameters"]
    if not isinstance(internal, dict) or set(internal) != {"hermetic", "isolated"}:
        raise ValueError(ERROR)
    if internal["hermetic"] is not True or internal["isolated"] is not True:
        raise ValueError(ERROR)
    return {
        "state": "invocation",
        "stage": "invocation",
        "stages": list(STAGES[:5]),
        "subjects": state["subjects"],
        "builderId": state["builderId"],
        "buildType": state["buildType"],
        "materials": dict(state["materials"]),
        "parameters": expected,
        "hermetic": True,
        "isolated": True,
        "startedOn": state["startedOn"],
        "finishedOn": state["finishedOn"],
    }


def judge_policy(state, policy=DEFAULT_POLICY, now=0):
    """Judge build timeline sanity and the hardened builder policy."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "invocation":
        return state
    now = _count(now, 0, MAX_CLOCK)
    if state["startedOn"] > state["finishedOn"]:
        raise ValueError(ERROR)
    if state["finishedOn"] > now:
        raise ValueError(ERROR)
    if not (state["hermetic"] and state["isolated"]):
        raise ValueError(ERROR)
    return {
        "state": "judged",
        "stage": "policy",
        "stages": list(STAGES[:6]),
        "policy": policy,
        "subjects": state["subjects"],
        "builderId": state["builderId"],
        "buildType": state["buildType"],
        "materials": dict(state["materials"]),
        "parameters": dict(state["parameters"]),
        "startedOn": state["startedOn"],
        "finishedOn": state["finishedOn"],
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "subjects": [],
        "digest": "",
    }


def run_provenance(document, trusted, pinned, parameters, policy=DEFAULT_POLICY, now=0):
    """Walk statement, subjects, builder, materials, invocation, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        statement = parse_statement(document)
    except ValueError:
        return _reject("statement", "malformed_statement")
    try:
        subjects = check_subjects(statement)
    except ValueError:
        return _reject("subjects", "malformed_subject")
    try:
        builder = check_builder(subjects, trusted)
    except ValueError:
        return _reject("builder", "builder_denied")
    try:
        materials = check_materials(builder, pinned)
    except ValueError:
        return _reject("materials", "material_mismatch")
    try:
        invocation = check_invocation(materials, parameters)
    except ValueError:
        return _reject("invocation", "parameter_mismatch")
    try:
        judged = judge_policy(invocation, policy, now)
    except ValueError:
        return _reject("policy", "policy_denied")
    digest = hashlib.sha256(
        "|".join(
            f"{subject['name']}={subject_digest(subject)}" for subject in judged["subjects"]
        ).encode("ascii")
    ).hexdigest()
    return {
        "state": "accepted",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "policy": policy,
        "subjects": [subject["name"] for subject in judged["subjects"]],
        "builderId": judged["builderId"],
        "parameters": dict(judged["parameters"]),
        "digest": digest,
    }