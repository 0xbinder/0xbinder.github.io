import { defineConfig } from 'astro/config';
import remarkCallouts from './src/plugins/remark-callouts.mjs';

export default defineConfig({
  // Your GitHub Pages address. For a project repo also uncomment `base`.
  site: 'https://0xbinder.github.io',
  // base: '/your-repo-name',
  markdown: {
    remarkPlugins: [remarkCallouts],
    shikiConfig: { themes: { light: 'github-light', dark: 'github-dark' } },
  },
});
