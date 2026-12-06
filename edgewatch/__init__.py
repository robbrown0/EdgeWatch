"""EdgeWatch edge monitoring command center."""

from .build import ASSET_CACHE_KEY, BUILD, REVISION, VERSION

__version__ = VERSION
__revision__ = REVISION
__build__ = BUILD
__asset_cache_key__ = ASSET_CACHE_KEY

__all__ = [
    "__version__",
    "__revision__",
    "__build__",
    "__asset_cache_key__",
]
