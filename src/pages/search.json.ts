import type { APIRoute } from 'astro';
import { getPosts, fmt, postUrl, readingTime } from '../lib/posts';

export const GET: APIRoute = async () => {
  const posts = await getPosts();
  const data = posts.map((p) => ({
    u: postUrl(p.id), t: p.data.title, x: p.data.description,
    d: p.data.date.toISOString(), f: fmt(p.data.date), c: p.data.categories, m: readingTime(p.body),
    s: [p.data.title, p.data.description, p.data.categories.join(' '), (p.body ?? '').replace(/[`#>*_\[\]()!{}|:]/g, ' ')]
      .join(' ').toLowerCase().replace(/\s+/g, ' ').slice(0, 8000),
  }));
  return new Response(JSON.stringify(data), { headers: { 'Content-Type': 'application/json' } });
};
