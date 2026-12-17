class MalformedNessusError(ValueError):
    """A .nessus export is missing data this tool expects and requires."""


class DuplicateScanFileError(Exception):
    """A .nessus file with the same SHA256 hash has already been ingested."""
