import { PERMISSION_IDS, RESERVED_PERMISSIONS, type PermissionId } from "./permissions.gen";

export { PERMISSION_IDS, RESERVED_PERMISSIONS, type PermissionId };

/** Cosmetic only: the backend is authoritative. Reserved capabilities are never offered. */
export function can(granted: readonly string[], id: PermissionId): boolean {
  return !RESERVED_PERMISSIONS.includes(id) && granted.includes(id);
}

export const canAny = (granted: readonly string[], ids: readonly PermissionId[]) =>
  ids.some((id) => can(granted, id));
