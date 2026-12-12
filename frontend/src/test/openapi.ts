// A small validator for the schema keywords contracts/openapi.yaml uses. Unknown keywords fail loudly.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parse } from "yaml";

export const spec: any = parse(readFileSync(resolve(process.cwd(), "../contracts/openapi.yaml"), "utf8"), { maxAliasCount: -1 });

const KNOWN = new Set(["$ref", "type", "properties", "required", "additionalProperties", "items", "enum", "nullable",
  "oneOf", "format", "pattern", "maxLength", "minLength", "minimum", "maximum", "description"]);

export const deref = (node: any): any =>
  node?.$ref ? deref(node.$ref.slice(2).split("/").reduce((n: any, key: string) => n[key], spec)) : node;

export function validate(schema: any, value: unknown, at = "$"): string[] {
  const s = deref(schema);
  const unknown = Object.keys(s).filter((k) => !KNOWN.has(k));
  if (unknown.length) return [`${at}: validator does not support ${unknown.join(", ")}`];
  if (value === null) return s.nullable ? [] : [`${at}: null not allowed`];
  if (s.oneOf) {
    const matches = s.oneOf.filter((option: any) => validate(option, value, at).length === 0).length;
    return matches === 1 ? [] : [`${at}: matches ${matches} of oneOf`];
  }
  const errors: string[] = [];
  if (s.enum && !s.enum.includes(value)) errors.push(`${at}: ${JSON.stringify(value)} not in enum`);
  const kind = Array.isArray(value) ? "array" : Number.isInteger(value) ? "integer" : typeof value;
  if (s.type && s.type !== kind && !(s.type === "number" && kind === "integer")) return [...errors, `${at}: expected ${s.type}, got ${kind}`];
  if (typeof value === "string") {
    if (s.pattern && !new RegExp(s.pattern).test(value)) errors.push(`${at}: pattern`);
    if (s.maxLength !== undefined && value.length > s.maxLength) errors.push(`${at}: too long`);
    if (s.minLength !== undefined && value.length < s.minLength) errors.push(`${at}: too short`);
    if (s.format === "date" && !/^\d{4}-\d{2}-\d{2}$/.test(value)) errors.push(`${at}: not a date`);
    if (s.format === "date-time" && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/.test(value)) errors.push(`${at}: not a UTC date-time`);
  }
  if (typeof value === "number") {
    if (s.minimum !== undefined && value < s.minimum) errors.push(`${at}: below minimum`);
    if (s.maximum !== undefined && value > s.maximum) errors.push(`${at}: above maximum`);
  }
  if (kind === "array" && s.items) (value as unknown[]).forEach((item, i) => errors.push(...validate(s.items, item, `${at}[${i}]`)));
  if (kind === "object") {
    const object = value as Record<string, unknown>;
    for (const key of s.required ?? []) if (!(key in object)) errors.push(`${at}.${key}: missing`);
    for (const [key, item] of Object.entries(object)) {
      const property = s.properties?.[key];
      if (property) errors.push(...validate(property, item, `${at}.${key}`));
      else if (s.additionalProperties === false) errors.push(`${at}.${key}: not in schema`);
      else if (typeof s.additionalProperties === "object") errors.push(...validate(s.additionalProperties, item, `${at}.${key}`));
    }
  }
  return errors;
}

export function operation(method: string, path: string): any {
  const templates = Object.keys(spec.paths).sort((a, b) => a.split("{").length - b.split("{").length);
  const template = templates.find((t) => new RegExp(`^${t.replace(/\{[^}]+\}/g, "[^/]+")}$`).test(path));
  return template ? spec.paths[template][method.toLowerCase()] : undefined;
}
