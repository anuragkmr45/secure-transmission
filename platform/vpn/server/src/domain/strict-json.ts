const JSON_NUMBER = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/u;
const JSON_WHITESPACE = new Set([' ', '\t', '\r', '\n']);
const SIMPLE_ESCAPES = new Set(['"', '\\', '/', 'b', 'f', 'n', 'r', 't']);
const MAXIMUM_JSON_DEPTH = 128;

/**
 * JSON.parse keeps only the last duplicate object member. Signed security
 * contracts cannot permit that parser-dependent ambiguity, so inspect the raw
 * UTF-8 JSON before parsing it.
 */
export function assertNoDuplicateJsonObjectKeys(text: string): void {
  let offset = 0;

  const fail = (message: string): never => {
    throw new Error(`Strict JSON validation failed at byte/character ${offset}: ${message}`);
  };
  const skipWhitespace = (): void => {
    while (offset < text.length && JSON_WHITESPACE.has(text[offset]!)) offset += 1;
  };
  const parseString = (): string => {
    if (text[offset] !== '"') fail('expected a JSON string');
    const start = offset;
    offset += 1;
    while (offset < text.length) {
      const character = text[offset]!;
      const code = text.charCodeAt(offset);
      if (character === '"') {
        offset += 1;
        return JSON.parse(text.slice(start, offset)) as string;
      }
      if (character === '\\') {
        offset += 1;
        const escape = text[offset] ?? fail('unterminated JSON escape');
        if (escape === 'u') {
          const digits = text.slice(offset + 1, offset + 5);
          if (!/^[0-9a-fA-F]{4}$/u.test(digits)) fail('invalid Unicode escape');
          offset += 5;
        } else {
          if (!SIMPLE_ESCAPES.has(escape)) fail('invalid JSON escape');
          offset += 1;
        }
        continue;
      }
      if (code < 0x20) fail('unescaped control character in JSON string');
      offset += 1;
    }
    return fail('unterminated JSON string');
  };
  const parseValue = (depth: number): void => {
    if (depth > MAXIMUM_JSON_DEPTH) fail('JSON nesting depth exceeds the accepted bound');
    skipWhitespace();
    const character = text[offset];
    if (character === '{') {
      offset += 1;
      skipWhitespace();
      const keys = new Set<string>();
      if (text[offset] === '}') {
        offset += 1;
        return;
      }
      for (;;) {
        skipWhitespace();
        const key = parseString();
        if (keys.has(key)) fail(`duplicate object member ${JSON.stringify(key)}`);
        keys.add(key);
        skipWhitespace();
        if (text[offset] !== ':') fail('expected colon after object member');
        offset += 1;
        parseValue(depth + 1);
        skipWhitespace();
        if (text[offset] === '}') {
          offset += 1;
          return;
        }
        if (text[offset] !== ',') fail('expected comma between object members');
        offset += 1;
      }
    }
    if (character === '[') {
      offset += 1;
      skipWhitespace();
      if (text[offset] === ']') {
        offset += 1;
        return;
      }
      for (;;) {
        parseValue(depth + 1);
        skipWhitespace();
        if (text[offset] === ']') {
          offset += 1;
          return;
        }
        if (text[offset] !== ',') fail('expected comma between array items');
        offset += 1;
      }
    }
    if (character === '"') {
      parseString();
      return;
    }
    for (const literal of ['true', 'false', 'null']) {
      if (text.startsWith(literal, offset)) {
        offset += literal.length;
        return;
      }
    }
    const number = text.slice(offset).match(JSON_NUMBER)?.[0] ?? fail('invalid JSON value');
    offset += number.length;
  };

  skipWhitespace();
  parseValue(0);
  skipWhitespace();
  if (offset !== text.length) fail('trailing content after JSON value');
}
