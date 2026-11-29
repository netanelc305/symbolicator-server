import bisect
from typing import Optional

from pydantic import BaseModel

from symbolicator_server.models import Image
from symbolicator_server.symbols_dao import SymbolsDao

# The DriverKit shared cache is mapped over the addresses of the system's, so an address alone tells none of its images
DRIVERKIT_PREFIX = "/System/DriverKit/"


class FunctionsQuery(BaseModel):
    """
    What a report asks to name its frames. A frame tells its image and an offset in it, or only where in
    the shared cache or the kernelcache it is. Kernel addresses go without bit 63, as stored.
    """
    device: Optional[str] = None
    build: Optional[str] = None
    # userland: offsets from the start of an image, by its UUID
    images: dict[str, list[int]] = {}
    # userland: offsets from the start of the shared cache, and unslid addresses in it
    shared_cache_offsets: list[int] = []
    shared_cache_addresses: list[int] = []
    # the kernelcache of the report; without it, the one of the build which holds most of kernel_images
    kernelcache: Optional[str] = None
    # kernel: offsets from the start of the code of an image, by its UUID
    kernel_images: dict[str, list[int]] = {}
    # kernel: unslid addresses in the kernelcache
    kernel_addresses: list[int] = []


def find_functions(dao: SymbolsDao, query: FunctionsQuery) -> dict:
    """ The answer of POST /functions: see the route. """
    return {"dsc": _find_userland(dao, query), "kernelcache": _find_kernel(dao, query)}


def _image_info(copy: Image) -> list:
    return [copy.path, copy.text_start, copy.text_start + copy.text_size]


def _find_userland(dao: SymbolsDao, query: FunctionsQuery) -> Optional[dict]:
    caches = dao.find_dscs(query.device, query.build) if query.device and query.build else []
    if not caches:
        return None
    start = next((cache.shared_region_start for cache in caches
                  if dao.has_dsc_image_outside(cache.uuid, DRIVERKIT_PREFIX)), None)
    images: dict[str, list] = {}

    def located(address: Optional[int]) -> Optional[list]:
        """ [the UUID of the image the address is in, its function or None], None if in no image. """
        if address is None:
            return None
        for cache in caches:
            copy = dao.find_dylib_in_cache(cache.uuid, address)
            if copy is not None and not copy.path.startswith(DRIVERKIT_PREFIX):
                uuid = dao.get_macho_uuid(copy.macho_id)
                images[uuid] = [*_image_info(copy), cache.uuid]
                return [uuid, dao.find_function(copy, address)]
        return None

    functions = {}
    for uuid, offsets in query.images.items():
        for cache in caches:
            copy = dao.find_image_copy(uuid.upper(), cache.uuid)
            if copy is not None:
                images[uuid.upper()] = [*_image_info(copy), cache.uuid]
                functions[uuid] = [dao.find_function(copy, copy.text_start + offset) for offset in offsets]
                break
    return {
        "start": start,
        "functions": functions,
        "offsets": [located(None if start is None else start + offset) for offset in query.shared_cache_offsets],
        "addresses": [located(address) for address in query.shared_cache_addresses],
        "images": images,
    }


def _find_kernel(dao: SymbolsDao, query: FunctionsQuery) -> Optional[dict]:
    asked = {uuid.upper() for uuid in query.kernel_images}
    if query.kernelcache:
        candidates = [query.kernelcache.upper()]
    elif query.device and query.build:
        candidates = [kernelcache.uuid for kernelcache in dao.find_kernelcaches(query.device, query.build)]
    else:
        candidates = []
    kernelcache = None
    infos = []
    most_held = -1 if query.kernelcache else 0  # the one of a build has to hold an image which was asked
    for candidate in candidates:
        candidate_infos = dao.get_kernelcache_images(candidate)
        held = sum(info.uuid in asked for info in candidate_infos)
        if candidate_infos and held > most_held:
            kernelcache, infos, most_held = candidate, candidate_infos, held
    if kernelcache is None:
        return None

    images: dict[str, list] = {}
    copies: dict[str, Optional[Image]] = {}

    def copy_of(uuid: str) -> Optional[Image]:
        if uuid not in copies:
            copies[uuid] = dao.find_image_copy(uuid, None, kernelcache)
            if copies[uuid] is not None:
                images[uuid] = _image_info(copies[uuid])
        return copies[uuid]

    starts = [info.text_start for info in infos]

    def located(address: int) -> Optional[list]:
        """
        [the UUID of the image whose code starts closest below the address, its function or None]: the code
        of the images is laid out back to back. None below the first image.
        """
        index = bisect.bisect_right(starts, address) - 1
        if index < 0:
            return None
        copy = copy_of(infos[index].uuid)
        if copy is None:
            return None
        return [infos[index].uuid, dao.find_function(copy, address) if address < infos[index].text_end else None]

    functions = {}
    for uuid, offsets in query.kernel_images.items():
        copy = copy_of(uuid.upper())
        if copy is not None:
            functions[uuid] = [dao.find_function(copy, copy.text_start + offset) for offset in offsets]
    return {
        "uuid": kernelcache,
        "functions": functions,
        "addresses": [located(address) for address in query.kernel_addresses],
        "images": images,
    }
