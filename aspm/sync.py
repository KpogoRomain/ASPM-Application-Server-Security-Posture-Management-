"""Dojo products -> assets.json (shared by the CLI and the scheduler)."""
from __future__ import annotations

from .assets import build_assets, content_hash, write_assets_json
from .manifests import load_manifests
from .models import Settings
from .state import upsert_asset_cache


def sync_assets(settings: Settings, conn, client, manifests=None):
    manifests = manifests if manifests is not None else load_manifests(settings.tools_dir)[0]
    products = client.products()
    ptypes = client.product_type_names()
    assets = build_assets(products, ptypes, manifests, settings)
    write_assets_json(settings.assets_file, assets)
    by_name = {p["name"]: p for p in products}
    for a in assets:
        upsert_asset_cache(conn, a.name, content_hash(by_name[a.name]), a.errors)
    return assets
