import { readFile } from 'node:fs/promises';

// Keep documentation contract checks scoped to their intended procedure.
// Unrelated examples in a consolidated guide must not satisfy or invalidate it.
export function documentationChapter(markdown, chapterId) {
  const marker = `<!-- reference-chapter:${chapterId} -->`;
  const start = markdown.indexOf(marker);
  if (start < 0 || markdown.indexOf(marker, start + marker.length) >= 0) {
    throw new Error(`Documentation chapter must exist exactly once: ${chapterId}`);
  }
  const end = markdown.indexOf('<!-- reference-chapter:', start + marker.length);
  return markdown.slice(start + marker.length, end < 0 ? undefined : end);
}

export async function readDocumentationChapter(book, chapterId) {
  if (!['ARCHITECTURE', 'OPERATIONS', 'DEMO', 'STATUS'].includes(book)) {
    throw new Error('Unknown documentation book');
  }
  const markdown = await readFile(new URL(`../../Docs/${book}.md`, import.meta.url), 'utf8');
  return documentationChapter(markdown, chapterId);
}
