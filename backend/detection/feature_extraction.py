"""Best-effort extraction of the 46 CICIoT2023 features from a packet window.

IMPORTANT LIMITATION
--------------------
This module reproduces the *documented* feature definitions over a window of
captured packets. It has NOT been proven equivalent to the extractor that
produced the training CSVs. That parity experiment (official PCAP -> official
extractor -> CSV, compared row by row with this module) is still open, so live
results are displayed as an experimental representation, never as verified
training-format input. See `docs/live-monitoring.md`.

The official extractor aggregates a fixed number of consecutive IPv4/ARP
packets (10 by default) per row, which is what we do here. Direction is defined
by the first packet of the window: packets from its source address are
outbound, the rest inbound.
"""

import numpy as np

_PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 2: "IGMP", 58: "IPv6-ICMP", 0: "ARP"}
_PORT_PROTOCOLS = {"HTTP": 80, "HTTPS": 443, "DNS": 53, "Telnet": 23, "SMTP": 25,
                   "SSH": 22, "IRC": 6667, "DHCP": (67, 68)}


def _flag_counts(packets):
    names = ("fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr")
    return {name: int(sum(bool(packet.get("flags", {}).get(name)) for packet in packets))
            for name in names}


def _directional(lengths, outbound):
    out = lengths[outbound]
    inbound = lengths[~outbound]
    return out, inbound


def extract_features(packets):
    """Return a feature dictionary for one window of parsed packets.

    `packets` must be non-empty and ordered by capture time. Each entry is a
    dictionary produced by `packet_capture.summarise_packet`.
    """
    if not packets:
        raise ValueError("Cannot extract features from an empty packet window.")

    stamps = np.asarray([packet["timestamp"] for packet in packets], dtype=np.float64)
    lengths = np.asarray([packet["length"] for packet in packets], dtype=np.float64)
    headers = np.asarray([packet["header_length"] for packet in packets], dtype=np.float64)
    ttls = np.asarray([packet["ttl"] for packet in packets], dtype=np.float64)
    protocols = [packet["protocol_number"] for packet in packets]
    flags = _flag_counts(packets)
    ports = [(packet.get("src_port") or 0, packet.get("dst_port") or 0) for packet in packets]

    order = np.argsort(stamps, kind="stable")
    stamps, lengths, headers, ttls = stamps[order], lengths[order], headers[order], ttls[order]
    ports = [ports[index] for index in order]
    ordered_packets = [packets[index] for index in order]

    span_seconds = float(stamps[-1] - stamps[0])
    span_microseconds = span_seconds * 1e6

    first_source = ordered_packets[0]["source_ip"]
    outbound = np.asarray([packet["source_ip"] == first_source for packet in ordered_packets])
    out_lengths, in_lengths = _directional(lengths, outbound)
    out_count, in_count = int(outbound.sum()), int((~outbound).sum())

    def rate(count):
        return count / span_seconds if span_seconds > 0 else 0.0

    def protocol_indicator(predicate):
        return float(np.mean([predicate(protocol, port) for protocol, port in
                              zip(protocols, ports)])) if packets else 0.0

    indicators = {
        name: float(np.mean([(port in ports_pair) for ports_pair in ports]))
        for name, port in (("HTTP", 80), ("HTTPS", 443), ("DNS", 53), ("Telnet", 23),
                           ("SMTP", 25), ("SSH", 22), ("IRC", 6667))
    }
    indicators["DHCP"] = protocol_indicator(
        lambda protocol, port: port[0] in (67, 68) or port[1] in (67, 68))
    indicators["TCP"] = float(np.mean([protocol == 6 for protocol in protocols]))
    indicators["UDP"] = float(np.mean([protocol == 17 for protocol in protocols]))
    indicators["ARP"] = float(np.mean([protocol == 0 for protocol in protocols]))
    indicators["ICMP"] = float(np.mean([protocol == 1 for protocol in protocols]))
    indicators["IPv"] = float(np.mean([protocol != 0 for protocol in protocols]))
    indicators["LLC"] = 0.0  # Ethernet LLC frames are not decoded by the capture layer.

    mean_out = float(out_lengths.mean()) if out_lengths.size else 0.0
    mean_in = float(in_lengths.mean()) if in_lengths.size else 0.0
    var_out = float(out_lengths.var()) if out_lengths.size else 0.0
    var_in = float(in_lengths.var()) if in_lengths.size else 0.0
    # The reference extractor aligns directional lengths by position (zip) and
    # divides by the outbound sample count, so unequal direction counts are
    # valid. `np.cov` cannot be used here: it requires equal-length arrays and
    # only yields the sample covariance (n-1), not the reference formula.
    covariance = (float(sum((a - mean_out) * (b - mean_in)
                            for a, b in zip(out_lengths, in_lengths)))
                  / out_lengths.size) if out_lengths.size else 0.0
    iat = float(np.mean(np.diff(stamps)) * 1e6) if len(stamps) > 1 else 0.0

    features = {
        "flow_duration": span_microseconds,
        "Header_Length": float(headers.mean()),
        "Protocol Type": float(protocols[0]),
        "Duration": float(ttls.mean()),
        "Rate": rate(len(packets)),
        "Srate": rate(out_count),
        "Drate": rate(in_count),
        **{f"{name}_flag_number": float(flags[name] > 0) for name in flags},
        **{f"{name}_count": float(flags[name]) for name in flags},
        **indicators,
        "Tot sum": float(lengths.sum()),
        "Min": float(lengths.min()),
        "Max": float(lengths.max()),
        "AVG": float(lengths.mean()),
        "Std": float(lengths.std()),
        "Tot size": float(lengths.mean()),
        "IAT": iat,
        "Number": float(len(packets)),
        "Magnitue": float(np.sqrt(mean_out + mean_in)),
        "Radius": float(np.sqrt(var_out + var_in)),
        "Covariance": covariance,
        "Variance": float(var_in / var_out) if var_out > 0 else var_in,
        "Weight": float(out_count * in_count),
    }
    return features


def to_schema(features, names):
    """Order an extracted dictionary exactly as the saved feature schema."""
    missing = [name for name in names if name not in features]
    if missing:
        raise ValueError(f"Live extractor cannot produce required features: {missing}")
    return {name: float(features[name]) for name in names}
