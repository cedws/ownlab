// Generates src/lib/api.gen.ts, the daemon's API types, from openapi.json
// (`npm run types`; `just openapi` updates both).

import { readFileSync, writeFileSync } from "node:fs";

const at = (path) => new URL(path, import.meta.url);
const { schemas } = JSON.parse(readFileSync(at("../../openapi.json"), "utf8")).components;

const known = new Set([
  "$ref", "additionalProperties", "anyOf", "const", "default", "description", "enum", "example", "examples", "format",
  "items", "maxItems", "maximum", "minItems", "minimum", "oneOf", "prefixItems", "properties", "required", "type",
]);
const key = (k) => (/^[A-Za-z_]\w*$/.test(k) ? k : JSON.stringify(k));
const doc = (s, indent) => {
  if (!s.description) return "";
  const lines = s.description.replaceAll("*/", "*\\/").split("\n");
  if (lines.length === 1) return `${indent}/** ${lines[0]} */\n`;
  return `${indent}/**\n${lines.map((l) => `${indent} * ${l}`.trimEnd()).join("\n")}\n${indent} */\n`;
};
const union = (types) => [...new Set(types)].join(" | ");
const list = (t) => (/[|{]/.test(t) ? `(${t})[]` : `${t}[]`);

function type(s, indent = "") {
  if (s === true) return "unknown";
  const odd = Object.keys(s).find((k) => !known.has(k));
  if (odd) throw new Error(`scripts/types.mjs doesn't know the schema keyword \`${odd}\``);
  if (s.$ref) return s.$ref.split("/").at(-1);
  if ("const" in s) return JSON.stringify(s.const);
  if (s.enum) return union(s.enum.map((v) => JSON.stringify(v)));
  if (s.oneOf || s.anyOf) return union((s.oneOf ?? s.anyOf).map((o) => type(o, indent)));
  if (Array.isArray(s.type)) return union(s.type.map((t) => type({ ...s, type: t }, indent)));
  switch (s.type) {
    case "string":
    case "boolean":
    case "null":
      return s.type;
    case "integer":
    case "number":
      return "number";
    case "array":
      return s.prefixItems ? `[${s.prefixItems.map((i) => type(i, indent)).join(", ")}]` : list(type(s.items ?? true, indent));
    case "object": {
      if (!s.properties) {
        return `Record<string, ${typeof s.additionalProperties === "object" ? type(s.additionalProperties, indent) : "unknown"}>`;
      }
      const inner = `${indent}  `;
      const fields = Object.entries(s.properties).map(
        ([k, v]) => `${doc(v, inner)}${inner}${key(k)}${s.required?.includes(k) ? "" : "?"}: ${type(v, inner)};\n`,
      );
      return `{\n${fields.join("")}${indent}}`;
    }
    default:
      return "unknown";
  }
}

const out = Object.entries(schemas)
  .sort(([a], [b]) => (a < b ? -1 : 1))
  .map(([name, s]) => `${doc(s, "")}export type ${name} = ${type(s)};\n`);
writeFileSync(at("../src/lib/api.gen.ts"), `// Made by scripts/types.mjs from openapi.json; don't edit.\n\n${out.join("\n")}`);
