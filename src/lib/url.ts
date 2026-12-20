const B = import.meta.env.BASE_URL.replace(/\/$/, '');
export const url = (p = '') => `${B}/${p}`;
