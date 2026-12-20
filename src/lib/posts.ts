import { getCollection, type CollectionEntry } from 'astro:content';
import type { ImageMetadata } from 'astro';
import { url } from './url';

export type Post = CollectionEntry<'posts'>;

// A featured.png / .jpg / .webp next to a post's markdown becomes its cover automatically.
// const covers = import.meta.glob<ImageMetadata>('/src/content/posts/**/featured.{png,jpg,jpeg,webp}', {
//   eager: true,
//   import: 'default',
// });

const covers = import.meta.glob<ImageMetadata>('/src/content/posts/**/test.{png,jpg,jpeg,webp}', {
  eager: true,
  import: 'default',
});

export function coverFor(post: Post): ImageMetadata | undefined {
  const dir = '/' + (post.filePath ?? '').replace(/[^/]+$/, '');
  return Object.entries(covers).find(([p]) => p.slice(0, p.lastIndexOf('/') + 1) === dir)?.[1];
}

export async function getPosts() {
  const all = await getCollection('posts', ({ data }) => import.meta.env.DEV || !data.draft);
  return all.sort((a, b) => +b.data.date - +a.data.date);
}

export const readingTime = (body = '') => Math.max(1, Math.round(body.split(/\s+/).length / 200));
export const fmt = (d: Date) =>
  d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
export const postUrl = (slug: string) => url(`posts/${slug}/`);
