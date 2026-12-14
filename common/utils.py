import hashlib
import logging
import sys
from typing import BinaryIO

import lxml.etree as ET

logger = logging.getLogger(__name__)

_SAFE_PARSER_ARGS = dict(no_network=True, resolve_entities=False, load_dtd=False)


class MalformedNessusError(ValueError):
    """A .nessus export is missing data this tool expects and requires."""


class DuplicateScanFileError(Exception):
    """A .nessus file with the same SHA256 hash has already been ingested."""


def get_host_properties_dict(host_properties_node) -> dict[str, str]:
    """Return a dict of host properties from a Nessus <HostProperties> node."""
    return {tag.get("name"): tag.text for tag in host_properties_node.iterfind("tag")}


def get_host_displayname(name, ip, fqdn, by_ip=False, by_fqdn=False) -> str:
    if by_ip:
        return ip
    if by_fqdn:
        return fqdn or ip
    return name or fqdn or ip


def iterparse_nessus(source, tag=None, events=("end",)) -> ET.iterparse:
    """Iterate over a .nessus file with safe parsing options."""
    return ET.iterparse(source, tag=tag, events=events, **_SAFE_PARSER_ARGS)


def get_input_source(args) -> BinaryIO | str:
    """Return the CLI's input: stdin or the --input-file path."""
    return sys.stdin.buffer if args.stdin else args.input_file


def get_required_child_text(element, tag: str, context: str) -> str:
    value = element.findtext(tag)
    if value is None:
        raise MalformedNessusError(f"Missing <{tag}> in {context}")
    return value


def get_required_attribute(element, name: str, context: str) -> str:
    value = element.get(name)
    if value is None:
        raise MalformedNessusError(f"Missing attribute '{name}' on {element.tag} in {context}")
    return value


def get_required_tag_value(tags: dict[str, str], name: str, context: str) -> str:
    if name not in tags:
        raise MalformedNessusError(f"Missing HostProperties tag '{name}' in {context}") from None
    return tags[name]


def get_nessus_scan_preferences(input_file: str) -> tuple[str | None, dict[str, str]]:
    """Return a dict of scan preferences from a .nessus file."""
    scan_policy: str | None = None
    preferences: dict[str, str] = {}
    for _, el in iterparse_nessus(input_file, tag="Policy"):
        scan_policy = get_required_child_text(el, "policyName", f"`get_nessus_scan_preferences` for {input_file}")

        preferences = {
            pref.findtext("name"): pref.findtext("value") or ""
            for pref in el.iterfind("Preferences/ServerPreferences/preference")
        }

        break  # only one <Policy> is expected in a .nessus file1

    if scan_policy is None and not preferences:
        raise MalformedNessusError(f"Missing <Policy> in {input_file}")
    elif scan_policy is None:
        logger.warning(f"Missing <policyName> in {input_file}")
    elif not preferences:
        logger.warning(f"Missing <Preferences/ServerPreferences> in {input_file}")

    return scan_policy, preferences


def get_file_sha256(path: str) -> str:
    """Return the SHA256 hash of a file."""
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def str_to_bool(val: str) -> bool:
    val = val.lower()
    if val in ["y", "yes", "t", "true", "on", "1"]:
        return True
    elif val in ["n", "no", "f", "false", "off", "0"]:
        return False
    else:
        raise ValueError(f"Not a boolean: {val!r}")
