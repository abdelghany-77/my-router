import scapy.all as scapy

print("Inspecting scapy.conf.route.routes...")
try:
    routes = scapy.conf.route.routes
    if routes:
        print(f"Found {len(routes)} routes.")
        print("\nInspecting all routes:")
        for i, route in enumerate(routes):
            print(f"Route {i}: {route}")
        print(f"First route tuple: {routes[0]}")
        print(f"Length of tuple: {len(routes[0])}")
    else:
        print("No routes found.")

    print("\nInspecting scapy.conf.route.route('0.0.0.0')...")
    gws = scapy.conf.route.route("0.0.0.0")
    print(f"Route result: {gws}")
    print(f"Length of route result: {len(gws)}")

except Exception as e:
    print(f"Error: {e}")
