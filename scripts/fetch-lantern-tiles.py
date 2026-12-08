#!/usr/bin/env python3
"""Fetch an offline {z}/{x}/{y}.png raster tile pack + center.txt for Lantern Hub (--map-tiles).

Uses Python 3 stdlib only (zero pip packages).

Example (Golden, BC — ~8 km radius, zooms 12..14):
  python3 scripts/fetch-lantern-tiles.py --lat 51.29869 --lon -116.96399 --radius-km 8 --zooms 12,13,14 --out /tmp/golden-tiles
"""

import argparse
import math
import os
import sys
import time
import urllib.error
import urllib.request

SOURCES = {
    "topo": "https://server.arcgisonline.com/ArcGIS/rest/services/World_Topo_Map/MapServer/tile/{z}/{y}/{x}",
    "nrcan": "https://maps-cartes.services.geo.ca/server2_serveur2/rest/services/BaseMaps/CBMT_CBCT_GEOM_3857/MapServer/tile/{z}/{y}/{x}",
    "carto-dark": "https://a.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png",
    "carto-light": "https://a.basemaps.cartocdn.com/rastertiles/voyager/{z}/{x}/{y}.png",
}


def lat_lon_to_tile(lat_deg: float, lon_deg: float, z: int) -> tuple[int, int]:
    n = 1 << z
    lat_rad = math.radians(max(-85.0511, min(85.0511, lat_deg)))
    x = int((lon_deg + 180.0) / 360.0 * n)
    y = int((1.0 - math.log(math.tan(lat_rad) + 1.0 / math.cos(lat_rad)) / math.pi) / 2.0 * n)
    return max(0, min(n - 1, x)), max(0, min(n - 1, y))


def main() -> int:
    ap = argparse.ArgumentParser(description="Download offline {z}/{x}/{y}.png tiles for Lantern Hub.")
    ap.add_argument("--lat", type=float, required=True, help="Centre latitude (WGS84/NAD83, e.g. 51.29869)")
    ap.add_argument("--lon", type=float, required=True, help="Centre longitude (WGS84/NAD83, e.g. -116.96399)")
    ap.add_argument("--radius-km", type=float, default=8.0, help="Coverage radius in km (default: 8)")
    ap.add_argument("--zooms", default="12,13,14", help="Comma-separated zoom levels (default: 12,13,14)")
    ap.add_argument("--source", choices=sorted(SOURCES.keys()), default="topo", help="Tile source: topo (default), nrcan, carto-dark, carto-light")
    ap.add_argument("--url", default=None, help="Optional custom XYZ tile URL template ({z}/{x}/{y})")
    ap.add_argument("--force", action="store_true", help="Overwrite existing tiles in --out")
    ap.add_argument("--delay", type=float, default=0.15, help="Delay between requests in seconds (default: 0.15)")
    ap.add_argument("--out", required=True, help="Output directory for {z}/{x}/{y}.png and center.txt")
    args = ap.parse_args()

    zooms = [int(z.strip()) for z in args.zooms.split(",") if z.strip()]
    if not zooms or any(z < 1 or z > 17 for z in zooms):
        print("zooms must be integers in 1..17", file=sys.stderr)
        return 1

    os.makedirs(args.out, exist_ok=True)
    default_z = zooms[len(zooms) // 2]
    with open(os.path.join(args.out, "center.txt"), "w", encoding="utf-8") as f:
        f.write(f"{args.lat:.6f} {args.lon:.6f} {default_z}\n")

    dlat = args.radius_km / 111.32
    dlon = args.radius_km / (111.32 * max(0.1, math.cos(math.radians(args.lat))))
    url_tpl = args.url or SOURCES[args.source]

    plan: list[tuple[int, int, int]] = []
    for z in zooms:
        x_min, y_min = lat_lon_to_tile(args.lat + dlat, args.lon - dlon, z)
        x_max, y_max = lat_lon_to_tile(args.lat - dlat, args.lon + dlon, z)
        if x_max - x_min < 3:
            x_min = max(0, x_min - 1)
            x_max = min((1 << z) - 1, x_min + 3)
        if y_max - y_min < 2:
            y_min = max(0, y_min - 1)
            y_max = min((1 << z) - 1, y_min + 2)
        for x in range(x_min, x_max + 1):
            for y in range(y_min, y_max + 1):
                plan.append((z, x, y))

    print(f"Fetching {len(plan)} tiles ({args.source}) into {args.out} (default Z{default_z})...")
    fetched = skipped = failed = 0
    for idx, (z, x, y) in enumerate(plan, 1):
        dest = os.path.join(args.out, str(z), str(x), f"{y}.png")
        if not args.force and os.path.isfile(dest) and os.path.getsize(dest) > 0:
            skipped += 1
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        req = urllib.request.Request(
            url_tpl.format(z=z, x=x, y=y),
            headers={"User-Agent": "LanternOfflineMapPrep/0.1 (Canadian community emergency hub)"},
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status != 200:
                    raise urllib.error.HTTPError(req.full_url, resp.status, "non-200", resp.headers, None)
                data = resp.read()
            if not (data.startswith(b"\x89PNG") or data.startswith(b"\xff\xd8")):
                raise ValueError("response is not a valid PNG/JPEG tile")
            tmp = dest + ".tmp"
            with open(tmp, "wb") as f:
                f.write(data)
            os.replace(tmp, dest)
            fetched += 1
            if idx % 20 == 0 or idx == len(plan):
                print(f"  [{idx}/{len(plan)}] fetched={fetched} skipped={skipped} failed={failed}")
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            failed += 1
            print(f"  warn: {z}/{x}/{y}: {e}", file=sys.stderr)
        time.sleep(args.delay)

    print(f"Done: fetched={fetched}, skipped={skipped}, failed={failed}. Run lantern with --map-tiles {args.out}")
    return 0 if failed < len(plan) else 1


if __name__ == "__main__":
    raise SystemExit(main())
