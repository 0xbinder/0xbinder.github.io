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
  { name: 'Offensive Mobile Security Expert (OMSE)', issuer: '8kSec', date: '2026-08', url: 'https://www.credly.com/badges/abf04111-ca31-45af-9525-391a0c2da15c/public_url', id:'abf04111-ca31-45af-9525-391a0c2da15c', placeholder: false },
  { name: 'Certified Mobile Pentester (CMPen) – Android', issuer: 'The SecOps Group', date: '2024-10', url: 'https://candidate.speedexam.net/certificate.aspx?SSTATE=am4131EniU8ntjp4bO5mXWYW6X+x3L3XxcUoTWn7E4tgGE0gYzyiei+B1eBxbyt4JZqM4Q8MFbwfFzoNm3ZtpcmFkzbApnIhqPXpxKO1vn4=', id: '9258152', placeholder: false },
  // { name: 'A certification you are working towards', issuer: 'Issuing organisation', date: '2026-03', status: 'in-progress', placeholder: true },
];
