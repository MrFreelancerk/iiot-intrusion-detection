"""Run the simulated devices from a terminal.

    python -m simulator
    python -m simulator --seconds 120 --attack port_scan --attack-after 20

The web application can also start and stop the simulator from the monitoring
page when IIOT_SIMULATOR_ENABLED=true; use one or the other, not both at once
(they would compete for the same gateway ports).
"""

import argparse
import time

from simulator.network import ATTACKS, DEFAULT_ATTACK_SECONDS, SimulatedNetwork


def main(argv=None):
    parser = argparse.ArgumentParser(description="Simulated IIoT devices on loopback addresses.")
    parser.add_argument("--seconds", type=float, default=0,
                        help="stop after this many seconds (default: run until Ctrl+C)")
    parser.add_argument("--attack", choices=sorted(ATTACKS), help="start one attack during the run")
    parser.add_argument("--attack-after", type=float, default=10,
                        help="seconds to wait before the attack starts (default 10)")
    parser.add_argument("--attack-seconds", type=float, default=DEFAULT_ATTACK_SECONDS,
                        help=f"attack duration (default {DEFAULT_ATTACK_SECONDS})")
    arguments = parser.parse_args(argv)

    network = SimulatedNetwork()
    network.start()
    print("Simulated devices are running. Capture the loopback interface to see them. Ctrl+C stops.")
    started = time.time()
    attacked = False
    try:
        while not arguments.seconds or time.time() - started < arguments.seconds:
            time.sleep(1)
            elapsed = time.time() - started
            if arguments.attack and not attacked and elapsed >= arguments.attack_after:
                network.start_attack(arguments.attack, seconds=arguments.attack_seconds)
                attacked = True
                print(f"Started {ATTACKS[arguments.attack]['label']} for {arguments.attack_seconds:g} s.")
            if int(elapsed) % 5 == 0:
                status = network.status()
                sent = ", ".join(f"{device['name']} {device['messages_sent']}" for device in status["devices"])
                attack = f" | attack: {status['attack']['label']}" if status["attack"] else ""
                print(f"[{int(elapsed):>4} s] messages sent: {sent}{attack}")
    except KeyboardInterrupt:
        pass
    finally:
        network.stop()
        print("Simulated devices stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
