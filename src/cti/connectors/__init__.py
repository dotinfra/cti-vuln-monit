"""Source connectors (FR-1): NVD, CISA KEV, FIRST EPSS, OSV.dev, CERT-FR, GHSA, CVE.org."""

from .base import Connector as Connector
from .base import RawRecord as RawRecord


def default_connectors(http):
    """Instantiate the poll-based connectors used by the scheduler."""
    from .certfr import CertFrConnector
    from .cveorg import CveOrgConnector
    from .ghsa import GhsaConnector
    from .kev import KevConnector
    from .nvd import NvdConnector

    return [
        NvdConnector(http),
        KevConnector(http),
        CertFrConnector(http),
        GhsaConnector(http),
        CveOrgConnector(http),
    ]
