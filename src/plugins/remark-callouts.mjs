// Turns kramdown/Chirpy "{: .prompt-info }" markers into styled callouts.
const RE = /\s*\{:\s*\.prompt-(info|tip|warning|danger)\s*\}\s*$/;

function mark(quote, kind) {
  quote.data = { ...quote.data, hName: 'aside', hProperties: { className: ['callout', `callout-${kind}`] } };
}

function walk(node) {
  if (!node.children) return;
  node.children.forEach(walk);
  for (let i = 0; i < node.children.length; i++) {
    const n = node.children[i];
    if (n.type === 'blockquote') {
      const para = n.children[n.children.length - 1];
      const last = para?.type === 'paragraph' && para.children[para.children.length - 1];
      if (last?.type === 'text' && RE.test(last.value)) {
        const kind = last.value.match(RE)[1];
        last.value = last.value.replace(RE, '');
        mark(n, kind);
      }
    } else if (n.type === 'paragraph' && n.children.length === 1 && n.children[0].type === 'text') {
      const m = n.children[0].value.match(/^\{:\s*\.prompt-(info|tip|warning|danger)\s*\}$/);
      const prev = node.children[i - 1];
      if (m && prev?.type === 'blockquote') { mark(prev, m[1]); node.children.splice(i, 1); i--; }
    }
  }
}

export default function remarkCallouts() { return (tree) => walk(tree); }
