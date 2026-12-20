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
import threading
import time

LIMITED_BROADCAST = "255.255.255.255"
BROADCAST_REFRESH_SECONDS = 300       # the routing table is read again after five minutes

_cache_lock = threading.Lock()
_cache = {"read_at": None, "addresses": frozenset()}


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
