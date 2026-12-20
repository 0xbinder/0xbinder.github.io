// Add your projects here. Featured ones are shown first and span the full width.
// Entries with `placeholder: true` only show while running `npm run dev`, never on the live site.
export type Project = {
  name: string;
  description: string;
  tags: string[];                       // tech / topics, also used for the filter chips
  year: number;
  status?: 'active' | 'wip' | 'archived';
  repo?: string;                        // source code link
  demo?: string;                        // live demo / download link
  writeup?: string;                     // slug of a blog post, e.g. 'binder-uaf-part-1'
  image?: string;                       // screenshot in /public, e.g. 'projects/scanner.png'
  featured?: boolean;
  placeholder?: boolean;
};

export const projects: Project[] = [
  // {
  //   name: 'Project name', year: 2025, status: 'active', featured: true,
  //   description: 'One or two sentences on what it does and why you built it.',
  //   tags: ['Android', 'Frida'], repo: 'https://github.com/0xbinder/project', writeup: 'post-slug',
  // },
  {
    name: 'CVE 2019 2215 - Android Binder UAF Local Privilege Escalation', year: 2026, status: 'archived', placeholder: false,
    description: 'A rewritten Proof-of-Concept / Local Privilege Escalation (LPE) exploit targeting CVE-2019-2215, a Use-After-Free vulnerability in the Android Binder driver.',
    tags: ['Android', 'Kernel', 'C'], repo: 'https://github.com/0xbinder/CVE_2019_2215', writeup: 'android-binder-use-after-free-analysis-part-1'
  },
  {
    name: 'CVE 2024 0044', year: 2026, status: 'archived', placeholder: false,
    description: 'CVE-2024-0044, identified in the createSessionInternal function of the PackageInstallerService.java file, is a high-severity vulnerability affecting Android versions 12 and 13. This vulnerability allows an attacker to perform a "run-as any app" attack, leading to local escalation of privilege without requiring user interaction',
    tags: ['Android', 'Userland', 'Python'], repo: 'https://github.com/0xbinder/CVE-2024-0044',
  },
  {
    name: 'CVE-2026-0073', year: 2026, status: 'archived', placeholder: false,
    description: 'An automated exploit for CVE-2026-0073 (Android ADB TLS Auth Bypass). Features a built-in mDNS/Zeroconf scanner to instantly discover randomized Wireless Debugging ports on Android 13+ and establishes a fully interactive raw PTY shell.',
    tags: ['Android', 'Userland', 'Python'], repo: 'https://github.com/0xbinder/CVE-2026-0073',
  },
];
