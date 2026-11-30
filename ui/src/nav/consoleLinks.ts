import type { ConsoleLinkView } from '../api/types';
import type { NavItem } from './navModel';

/** Who a console session is, for the modules' links: a tenant's user (its admins included), or
 *  platform staff, superusers included. */
export type LinkViewer = 'tenant' | 'staff';

/** The viewer kind of a session from its whoami facts: staff and superusers see staff links. */
export function linkViewer(who: { superuser: boolean; staff: boolean }): LinkViewer {
  return who.superuser || who.staff ? 'staff' : 'tenant';
}

/** One top-level sidebar entry per module link meant for `viewer`, in the order the manager lists
 *  them. The links are navigation only: the page behind each one checks its own access. */
export function consoleLinkItems(links: ConsoleLinkView[], viewer: LinkViewer): NavItem[] {
  return links
    .filter(l => l.audience === 'everyone' || l.audience === viewer)
    .map(l => ({ id: `link-${l.module}-${l.id}`, label: l.label, icon: 'link', external: 'href', href: l.href }));
}
