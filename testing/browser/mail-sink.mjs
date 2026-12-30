// A mail server that accepts everything and appends it to a file, one JSON object per mail
import fs from 'node:fs';
import net from 'node:net';

function decode(part) {
  const [, head, content] = part.match(/^([\s\S]*?)\r\n\r\n([\s\S]*)$/) || [, '', part];
  const encoding = head.match(/^content-transfer-encoding:\s*(\S+)/im)?.[1].toLowerCase();
  if (encoding === 'base64') return Buffer.from(content, 'base64').toString();
  if (encoding !== 'quoted-printable') return content;
  const bytes = content.replace(/=\r\n/g, '').replace(/=([0-9A-F]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
  return Buffer.from(bytes, 'latin1').toString();
}

/** The parts that hold content, out of any nested ones */
function leaves(part) {
  const head = part.split('\r\n\r\n', 1)[0];
  const boundary = head.match(/boundary="?([^";\r\n]+)/i)?.[1];
  return boundary
    ? part
        .split(`--${boundary}`)
        .slice(1, -1)
        .flatMap((inner) => leaves(inner.replace(/^\r\n/, '')))
    : [part];
}

function parse(raw) {
  const parts = leaves(raw);
  const body = (type) => decode(parts.find((part) => new RegExp(`^content-type:\\s*${type}`, 'im').test(part)) || '');
  return {
    subject: raw.match(/^subject:\s*(.*(?:\r\n[ \t].*)*)/im)?.[1].replace(/\r\n[ \t]/g, ' ') || '',
    text: body('text/plain'),
    links: [...body('text/html').matchAll(/href="([^"]+)"/g)].map(([, link]) => link.replace(/&amp;/g, '&')),
  };
}

export async function startMailSink(file) {
  fs.writeFileSync(file, '');
  const server = net.createServer((socket) => {
    let buffer = '';
    let to = [];
    let data = false;
    socket.setEncoding('latin1').on('error', () => {});
    socket.write('220 sink\r\n');
    socket.on('data', (chunk) => {
      buffer += chunk;
      for (;;) {
        const end = buffer.indexOf(data ? '\r\n.\r\n' : '\r\n');
        if (end < 0) return;
        const line = buffer.slice(0, end);
        buffer = buffer.slice(end + (data ? 5 : 2));
        if (data) {
          const raw = Buffer.from(line.replace(/^\.\./gm, '.'), 'latin1').toString();
          fs.appendFileSync(file, JSON.stringify({ time: Date.now(), to, ...parse(raw) }) + '\n');
          [to, data] = [[], false];
        } else if (/^rcpt/i.test(line)) to.push(line.match(/<(.*)>/)[1]);
        else if (/^data/i.test(line)) data = true;
        socket.write(data ? '354 go\r\n' : /^quit/i.test(line) ? '221 bye\r\n' : '250 ok\r\n');
      }
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { port: server.address().port, close: () => server.close() };
}
