"""CVE plugin package. Importing it registers every plugin into fingerprint.REGISTRY."""
from . import apache  # noqa: F401
from . import golang  # noqa: F401
from . import gunicorn  # noqa: F401
from . import haproxy  # noqa: F401
from . import nodejs  # noqa: F401
from . import varnish  # noqa: F401
from . import waitress  # noqa: F401
