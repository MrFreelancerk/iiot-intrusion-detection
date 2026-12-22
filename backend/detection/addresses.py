"""What an address on the monitored network is: a local device, an internet host or a group.

One place decides this for the monitoring page, the dashboard and the learned limits,
so the three always agree.

* `local`: a device on the monitored network (private, loopback or link-local range).
* `internet`: a public host that a local device talks to. It is not a device of the
  monitored network.
* `group`: an address that reaches many devices at once: multicast (224.0.0.0/4,
  ff00::/8), the limited broadcast 255.255.255.255 and the directed broadcast of a
  network this computer is attached to, such as 192.168.1.255 on a /24. Discovery
  protocols (mDNS, SSDP, LLMNR, NetBIOS) send to these addresses all the time. A group
  address is never a device.

A directed broadcast cannot be recognised from the address alone: 10.0.1.255 is a
broadcast on a /24 and an ordinary host on a /16. The networks of this computer are
therefore read from its routing table (`local_broadcasts`). Records of a network this
computer is no longer attached to are classified without that knowledge.
"""

import ipaddress
import socket
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

LIMITED_BROADCAST = "255.255.255.255"
BROADCAST_REFRESH_SECONDS = 300       # the routing table is read again after five minutes

_cache_lock = threading.Lock()
_cache = {"read_at": None, "addresses": frozenset()}
# Which addresses are this computer's own and which are the routers it reaches the internet
# through. Pages name them ("This computer", "Router") so that a person need not know them.
IDENTITY_REFRESH_SECONDS = 60
_identity = {"read_at": None, "own": frozenset(), "gateways": frozenset()}

# DNS resolution runs independently of capture and request processing. Bound both
# the work in flight and the cache so a capture with many public IPs stays responsive.
_HOSTNAME_TTL = 3600
_HOSTNAME_FAILURE_TTL = 300
_HOSTNAME_CACHE_LIMIT = 4096
_HOSTNAME_PENDING_LIMIT = 16
_hostname_lock = threading.Lock()
_hostname_cache = OrderedDict()
_hostname_pending = set()
_hostname_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="iiot-dns")


def _resolve_public_hostname(address):
    hostname = None
    try:
        name = socket.gethostbyaddr(address)[0].rstrip(".")
        if name and name != address:
            hostname = name
    except (OSError, UnicodeError):
        pass
    finally:
        ttl = _HOSTNAME_TTL if hostname else _HOSTNAME_FAILURE_TTL
        with _hostname_lock:
            _hostname_cache[address] = (time.monotonic() + ttl, hostname)
            _hostname_cache.move_to_end(address)
            while len(_hostname_cache) > _HOSTNAME_CACHE_LIMIT:
                _hostname_cache.popitem(last=False)
            _hostname_pending.discard(address)


def public_hostnames(addresses):
    """Return cached PTR hostnames and queue missing public IPs without waiting for DNS."""
    now = time.monotonic()
    result = {}
    with _hostname_lock:
        for address in addresses:
            try:
                parsed = ipaddress.ip_address(address)
            except ValueError:
                continue
            if not parsed.is_global or parsed.is_multicast:
                result[address] = {"hostname": None, "hostname_status": "unavailable"}
                continue
            cached = _hostname_cache.get(address)
            if cached and cached[0] > now:
                _hostname_cache.move_to_end(address)
                hostname = cached[1]
                result[address] = {"hostname": hostname, "hostname_status": "resolved" if hostname else "unavailable"}
                continue
            if address not in _hostname_pending and len(_hostname_pending) < _HOSTNAME_PENDING_LIMIT:
                _hostname_pending.add(address)
                _hostname_executor.submit(_resolve_public_hostname, address)
            result[address] = {"hostname": None, "hostname_status": "pending"}
    return result


def peer_kind(address, broadcasts=frozenset()):
    """`local`, `internet` or `group` for a valid address; None for anything else."""
    try:
        parsed = ipaddress.ip_address(str(address).split("%", 1)[0])
    except ValueError:
        return None
    if parsed.is_unspecified:
        return None
    text = str(parsed)
    if parsed.is_multicast or text == LIMITED_BROADCAST or text in broadcasts:
        return "group"
    if parsed.is_private or parsed.is_loopback or parsed.is_link_local:
        return "local"
    return "internet"


def is_device_address(address, broadcasts=frozenset()):
    """True for an address that can belong to a device on the monitored network."""
    return peer_kind(address, broadcasts) == "local"


def broadcasts_from_routes(routes, output_addresses=None):
    """Directed broadcast addresses of the networks in a routing table.

    `routes` holds Scapy's route tuples (network, mask, gateway, interface, output
    address, metric) with the network and mask as 32-bit integers. Host routes (/32),
    point-to-point links (/31) and the default route (/0) have no broadcast address.
    `output_addresses` keeps only the routes of these local addresses (one interface).
    """
    found = set()
    for route in routes:
        try:
            network, mask, output = int(route[0]), int(route[1]), str(route[4])
        except (IndexError, TypeError, ValueError):
            continue
        if output_addresses is not None and output not in output_addresses:
            continue
        prefix = bin(mask & 0xFFFFFFFF).count("1")
        if not 0 < prefix < 31:
            continue
        try:
            block = ipaddress.ip_network((network & mask, prefix))
        except ValueError:
            continue
        # The multicast range has a route of its own; it is no network with a broadcast.
        if block.is_multicast or block.is_reserved:
            continue
        found.add(str(block.broadcast_address))
    return frozenset(found)


def local_broadcasts(refresh=False, clock=time.monotonic):
    """Directed broadcast addresses of every IPv4 network this computer is attached to.

    Read from Scapy's routing table and cached for a few minutes. Empty when Scapy is
    not installed, so the dashboard keeps working without capture support. `refresh`
    reads the table again now (a capture start: the computer may have changed networks).
    """
    now = clock()
    with _cache_lock:
        read_at = _cache["read_at"]
        if not refresh and read_at is not None and now - read_at < BROADCAST_REFRESH_SECONDS:
            return _cache["addresses"]
    try:
        from scapy.all import conf
        if refresh:
            conf.route.resync()
        found = broadcasts_from_routes(conf.route.routes)
    except Exception:  # no Scapy, or a routing table it could not read
        found = frozenset()
    with _cache_lock:
        _cache.update(read_at=now, addresses=found)
    return found


def networks_from_routes(routes, output_addresses=(), interface=None):
    """The IPv4 networks an adapter is attached to, as sorted CIDR texts ("192.168.1.0/24").

    `routes` are Scapy's route tuples (network, mask, gateway, interface, output address,
    metric). A route belongs to the adapter when it names `interface` (Scapy's identifier
    of the adapter) or one of `output_addresses`, the adapter's own addresses. The
    identifier still matches after the adapter was given another address on another
    network. Host routes, point-to-point links, the default route and the multicast range
    are no networks of devices.
    """
    wanted = {str(address) for address in output_addresses}
    found = set()
    for route in routes:
        try:
            network, mask, through, output = int(route[0]), int(route[1]), str(route[3]), str(route[4])
        except (IndexError, TypeError, ValueError):
            continue
        if not (output in wanted or (interface is not None and through == str(interface))):
            continue
        prefix = bin(mask & 0xFFFFFFFF).count("1")
        if not 0 < prefix < 31:
            continue
        try:
            block = ipaddress.ip_network((network & mask, prefix))
        except ValueError:
            continue
        if block.is_multicast or block.is_reserved or block.is_loopback or block.is_link_local:
            continue
        found.add(str(block))
    return sorted(found)


def interface_networks(addresses=(), interface=None):
    """The networks of one adapter, read from the routing table now.

    The adapter is named by Scapy's identifier (`interface`), by its own `addresses`, or
    both. Limits learned from normal traffic belong to one network: the same adapter
    ("Wi-Fi") is on another network at home, on a phone hotspot and at a college. Empty
    when the routing table cannot be read or names no network for the adapter, as in the
    seconds between leaving one network and joining the next.
    """
    try:
        from scapy.all import conf
        conf.route.resync()
        return networks_from_routes(conf.route.routes, addresses, interface)
    except Exception:  # no Scapy, or a routing table it could not read
        return []


def _own_addresses():
    """The addresses of this computer's adapters right now, IPv4 and IPv6."""
    found = set()
    try:
        for entry in socket.getaddrinfo(socket.gethostname(), None):
            found.add(str(entry[4][0]).split("%", 1)[0])
    except OSError:  # a host name that does not resolve: no address is called its own
        pass
    return frozenset(found)


def _default_gateways():
    """The routers of this computer's default routes, read from Scapy's routing table."""
    try:
        from scapy.all import conf
        conf.route.resync()
        return frozenset(str(route[2]) for route in conf.route.routes
                         if int(route[0]) == 0 and int(route[1]) == 0
                         and str(route[2]) not in ("", "0.0.0.0"))
    except Exception:  # no Scapy, or a routing table it could not read
        return frozenset()


def network_identity(clock=time.monotonic):
    """This computer's own addresses and its routers, read at most once a minute."""
    now = clock()
    with _cache_lock:
        read_at = _identity["read_at"]
        if read_at is not None and now - read_at < IDENTITY_REFRESH_SECONDS:
            return {"own": _identity["own"], "gateways": _identity["gateways"]}
    own, gateways = _own_addresses(), _default_gateways()
    with _cache_lock:
        _identity.update(read_at=now, own=own, gateways=gateways)
    return {"own": own, "gateways": gateways}


def describe_addresses(addresses, broadcasts=frozenset(), names=None, identity=None):
    """What each address is, in the terms a page shows to a person.

    Returns {address: {"kind", "role", "name"}}. `kind` is `local`, `internet` or `group`
    (`peer_kind`). `role` is "self" for an address of this computer, "gateway" for the
    router of its default route, else None; both describe the network this computer is on
    now, so records of an earlier network are only named when the address still fits.
    `name` comes from `names` (the simulated devices have names), else None.
    """
    identity = network_identity() if identity is None else identity
    names = names or {}
    described = {}
    for address in addresses:
        if not address:
            continue
        text = str(address)
        kind = peer_kind(text, broadcasts)
        role = None
        if text in identity["own"]:
            role = "self"
        elif kind == "local" and text in identity["gateways"]:
            role = "gateway"
        described[text] = {"kind": kind, "role": role, "name": names.get(text)}
    return described
