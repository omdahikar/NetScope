# debug_scapy_conf.py
print("--- Inspecting Scapy's Internal Interface Configuration ---")

try:
    from scapy.config import conf
    from scapy.consts import WINDOWS

    print(f"Scapy version: {conf.version}")
    print(f"Running on Windows: {WINDOWS}")

    if not conf.ifaces:
        print("\n[CRITICAL] Scapy's internal interface list (conf.ifaces) is empty.")
        print("This points to a fundamental issue with the Npcap driver integration.")
    else:
        print(f"\nFound {len(conf.ifaces)} interfaces in conf.ifaces.")

        for i, iface in enumerate(conf.ifaces.values(), 1):
            print(f"\n--- Interface #{i} ---")
            # vars() gets all attributes of an object as a dictionary, showing us everything.
            print(vars(iface))

except Exception as e:
    print(f"\n[ERROR] An error occurred: {e}")