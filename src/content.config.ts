import { defineCollection, z } from 'astro:content';
import { glob } from 'astro/loaders';

const slugify = (s: string) =>
  s.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim()
    .replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'post';

// Reads your existing Chirpy-style posts as they are: posts/<folder>/index.md + images beside it.
// Unknown keys (layout, cover, useRelativeCover...) are ignored.
const posts = defineCollection({
  loader: glob({
    pattern: '**/*.md',
    base: './src/content/posts',
    generateId: ({ entry, data }) =>
      (data.slug as string) ?? slugify(entry.split('/')[0].replace(/\.md$/, '')),
  }),
  schema: z.object({
    title: z.string(),
    description: z.string().default(''),
    date: z.coerce.date(),
    author: z.string().default('0xbinder'),
    categories: z.array(z.string()).default([]),
    draft: z.boolean().default(false),
    slug: z.string().optional(),
  }),
});

export const collections = { posts };
