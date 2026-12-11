/**
 * A tiny "browser" for tests: keeps cookies, follows redirects manually so each hop
 * of the OAuth flow can be inspected, and stops when it reaches the client's redirect_uri.
 */
export class Browser {
  private readonly cookies = new Map<string, string>();

  private cookieHeader(): string {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  private store(res: Response) {
    for (const raw of res.headers.getSetCookie()) {
      const [pair] = raw.split(';');
      const index = pair!.indexOf('=');
      const name = pair!.slice(0, index).trim();
      const value = pair!.slice(index + 1).trim();
      if (!value || /expires=Thu, 01 Jan 1970/i.test(raw)) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }

  async request(url: string, init: RequestInit = {}): Promise<Response> {
    const res = await fetch(url, {
      ...init,
      redirect: 'manual',
      headers: { ...(init.headers as Record<string, string>), cookie: this.cookieHeader() },
    });
    this.store(res);
    return res;
  }

  get(url: string) {
    return this.request(url);
  }

  postForm(url: string, form: Record<string, string>) {
    return this.request(url, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(form),
    });
  }

  postJson(url: string, body: unknown, headers: Record<string, string> = {}) {
    return this.request(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', ...headers },
      body: JSON.stringify(body),
    });
  }

  /**
   * Follows redirects until either the client's redirect_uri is reached (returns its URL)
   * or a page is rendered (returns the HTML page and its URL).
   */
  async follow(start: Response, startUrl: string, redirectUri: string): Promise<{ callback?: URL; page?: { url: string; html: string; status: number } }> {
    let res = start;
    let url = startUrl;
    for (let hops = 0; hops < 15; hops++) {
      if (res.status >= 300 && res.status < 400) {
        url = new URL(res.headers.get('location')!, url).href;
        if (url.startsWith(redirectUri)) return { callback: new URL(url) };
        res = await this.get(url);
        continue;
      }
      return { page: { url, html: await res.text(), status: res.status } };
    }
    throw new Error('Too many redirects');
  }
}

export function csrfFrom(html: string): string {
  const match = /data-csrf="([^"]+)"|name="csrf" value="([^"]+)"/.exec(html);
  if (!match) throw new Error('No CSRF token on page');
  return (match[1] ?? match[2])!;
}

/** Parses a JSON response body; tests read many shapes, so the result is loosely typed. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function json(res: Response | Promise<Response>): Promise<any> {
  return (await res).json();
}
