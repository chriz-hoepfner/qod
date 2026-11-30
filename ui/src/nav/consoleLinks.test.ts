import { describe, expect, it } from 'vitest';
import type { ConsoleLinkView } from '../api/types';
import { consoleLinkItems, linkViewer } from './consoleLinks';
import { visibleNav, type NavCtx } from './navModel';

const links: ConsoleLinkView[] = [
  { module: 'hosted', id: 'portal', label: 'Portal', href: '/portal/', audience: 'tenant' },
  { module: 'hosted', id: 'ops', label: 'Operations', href: '/portal/ops/', audience: 'staff' },
  { module: 'docs', id: 'help', label: 'Help', href: '/help/', audience: 'everyone' },
];

const ctx: NavCtx = { superuser: false, admin: true, telemetry: true, fleet: false, starlake: false, scope: { kind: 'all' } };

describe('linkViewer', () => {
  it('treats staff and superusers as staff, everyone else as a tenant user', () => {
    expect(linkViewer({ superuser: true, staff: false })).toBe('staff');
    expect(linkViewer({ superuser: false, staff: true })).toBe('staff');
    expect(linkViewer({ superuser: false, staff: false })).toBe('tenant');
  });
});

describe('consoleLinkItems', () => {
  it("keeps the viewer's links and everyone's, in the manager's order", () => {
    expect(consoleLinkItems(links, 'tenant').map(i => i.id)).toEqual(['link-hosted-portal', 'link-docs-help']);
    expect(consoleLinkItems(links, 'staff').map(i => i.id)).toEqual(['link-hosted-ops', 'link-docs-help']);
  });

  it('is empty with no links', () => {
    expect(consoleLinkItems([], 'tenant')).toEqual([]);
  });

  it('resolves to enabled top-level entries that leave the console for their href', () => {
    const [portal] = visibleNav(consoleLinkItems(links, 'tenant'), ctx);
    expect(portal).toEqual({
      id: 'link-hosted-portal',
      label: 'Portal',
      icon: 'link',
      to: null,
      external: 'href',
      href: '/portal/',
      disabled: false,
      disabledReason: null,
      children: [],
    });
  });
});
