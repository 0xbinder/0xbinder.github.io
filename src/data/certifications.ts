// Add your certifications here. Newest order doesn't matter, the page sorts them.
// Entries with `placeholder: true` only show while running `npm run dev`, never on the live site.
export type Cert = {
  name: string;
  issuer: string;
  date: string;          // 'YYYY-MM'
  status?: 'earned' | 'in-progress';
  id?: string;           // credential ID
  url?: string;          // link to verify it
  badge?: string;        // e.g. '/certs/badge.png' (file in /public)
  placeholder?: boolean;
};

export const certifications: Cert[] = [
  // { name: 'Certification name', issuer: 'Issuer', date: '2025-06', id: 'ABC123', url: 'https://...' },
  { name: 'Your certification name', issuer: 'Issuing organisation', date: '2025-06', url: 'https://example.com', placeholder: true },
  { name: 'Another certification', issuer: 'Issuing organisation', date: '2024-11', id: 'CREDENTIAL-ID', placeholder: true },
  { name: 'A certification you are working towards', issuer: 'Issuing organisation', date: '2026-03', status: 'in-progress', placeholder: true },
];
