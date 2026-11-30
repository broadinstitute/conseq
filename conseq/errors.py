class ArtifactTypeMismatch(Exception):
    pass


class MissingOutputDeclaration(Exception):
    """A rule declares neither `outputs` nor `output_types`, so we can't tell what it produces"""


class ArtifactProducedTwice(Exception):
    """An execution's output is an artifact which another execution already produced.

    Each artifact should come from one and only one execution.
    """
