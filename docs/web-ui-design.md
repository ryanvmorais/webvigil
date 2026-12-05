# Web UI design reference

The visual language of the dashboard in `web/`: where the design tokens live, the severity
scale, and the one accessibility rule that shapes every badge. This is a reference — for
running the dashboard see [web-ui.md](web-ui.md), and for why Tailwind and shadcn/ui were
chosen see [stack.md](stack.md).

The UI has no component catalogue (no Storybook, no static style guide) on purpose: the
components are React, so a copy would drift from the code. The code and `globals.css` are
the source of truth; this page maps them.

## Where things live

| What | Where |
|---|---|
| Design tokens, theme mapping, base reset | `web/src/app/globals.css` |
| Severity names, labels, colour classes | `web/src/lib/severity.ts` |
| App icon (the logo, light and dark; Next serves it as the favicon) | `web/src/app/icon.svg` |
| Logo component (the header and the sign-in pages; one path in four files, kept equal by `tests/unit/test_logo_assets.py`) | `web/src/components/logo.tsx` |
| Vendored shadcn/ui primitives | `web/src/components/ui/` |
| Domain components (badges, tables, forms) | `web/src/components/` |
| Class merging helper (`cn`) | `web/src/lib/utils.ts` |
| shadcn CLI configuration | `web/components.json` |

## Design tokens

Every token is a bare HSL channel triple (`H S% L%`) on `:root`, consumed as
`hsl(var(--token))` through an `@theme inline` block. That is what makes utilities such as
`bg-background` or `text-severity-high` resolve to the token. `inline` matters: the
`prefers-color-scheme` override still applies at the point of use.

The semantic set is the shadcn "slate" palette:

| Token | Light | Dark | Used for |
|---|---|---|---|
| `--background` | `0 0% 100%` | `222.2 84% 4.9%` | Page background |
| `--foreground` | `222.2 84% 4.9%` | `210 40% 98%` | Body text |
| `--primary` | `222.2 47.4% 11.2%` | `210 40% 98%` | Primary button, default badge |
| `--secondary`, `--muted`, `--accent` | `210 40% 96.1%` | `217.2 32.6% 17.5%` | Subtle surfaces |
| `--muted-foreground` | `215.4 16.3% 46.9%` | `215 20.2% 65.1%` | Secondary text |
| `--destructive` | `0 72.2% 50.6%` | `0 72% 60%` | Destructive actions and error text |
| `--destructive-foreground` | `210 40% 98%` | `222.2 84% 4.9%` | Label on a destructive button |
| `--success` | `163 100% 24%` | `160 84% 45%` | Positive state text ("Completed", "Password changed") |
| `--border`, `--input` | `214.3 31.8% 91.4%` | `217.2 32.6% 17.5%` | Borders and field outlines |
| `--ring` | `222.2 84% 4.9%` | `212.7 26.8% 83.9%` | Focus ring |

`--card` and `--popover` follow `--background`; each `*-foreground` pairs with its surface.
The full list is in `globals.css`.

**Radius.** One base value, `--radius: 0.5rem`, with `lg` equal to the base, `md` two pixels
smaller and `sm` four pixels smaller.

**Typography.** A system font stack only (`ui-sans-serif`, `system-ui`, `Segoe UI`,
`Roboto`, …). The UI ships no web font, so there is no external request and no layout shift
on load.

**Layout width.** Content is centred with `mx-auto w-full max-w-[1200px] px-6` (header,
the mobile logout row, main). Tailwind v4's `container` utility is not configurable that way, so the
shell uses the explicit classes instead.

**Dark mode.** The theme follows the operating system through
`@media (prefers-color-scheme: dark)`. There is no `.dark` class and no toggle (spec 003,
RF-02 and ADR-8). The trade-off is that users cannot override the OS preference.

## Severity scale

Five tokens, one hue per level, with names and order mirroring the engine's `Severity` enum.
Lightness rises in the dark set so the colours keep their contrast on a dark background.

| Level | Token | Light | Dark | Hue |
|---|---|---|---|---|
| `INFO` | `--severity-info` | `215.4 16.3% 46.9%` | `215 20.2% 65.1%` | slate grey |
| `LOW` | `--severity-low` | `199 89% 35%` | `199 89% 60%` | sky blue |
| `MEDIUM` | `--severity-medium` | `38 92% 31%` | `38 92% 60%` | amber |
| `HIGH` | `--severity-high` | `24 95% 37%` | `24 95% 63%` | orange |
| `CRITICAL` | `--severity-critical` | `0 72.2% 50.6%` | `0 72% 60%` | red |

These colours are badge *text*, so every level has to reach the WCAG AA ratio of 4.5:1, on
the page background and on the muted surface a table row takes on hover. In the light set
`LOW`, `MEDIUM` and `HIGH` sit at the lowest lightness that does, keeping the hue (the mid-tone
values they had before measured 2.1 to 2.9:1). `globals.test.ts` computes the ratios from
`globals.css` for every text token in both themes, so a token change that breaks the floor
fails the unit suite.

`SEVERITY_CLASS` in `severity.ts` maps each level to its utility classes:
`border-severity-<level>/40 text-severity-<level>` (the border opacity is `/50` for
`CRITICAL`). `SEVERITY_DESC` lists the levels highest first — the order the API returns
findings in, which the UI never re-sorts.

## Colour is never the only signal

The accessibility baseline (spec 003, RNF-05) says colour must not be the only way a
severity or status is conveyed: an icon or a text label comes with it. Every badge applies
the rule:

| Component | Signal besides colour |
|---|---|
| `SeverityBadge` | A distinct icon per level (`Info`, `ShieldQuestion`, `ShieldAlert`, `AlertTriangle`, `AlertOctagon`) and the level name |
| `StatusBadge` | A distinct icon per status and the status name; `running` also spins |
| `ModeBadge` | The words "Active" / "Passive"; only "Active" takes the `severity-high` colour |
| `ConfidenceBadge` | Text only ("Low confidence" …), in `text-muted-foreground` |
| `SeveritySummary` | One chip per non-zero severity, highest first, with the count in words |

Icons come from `lucide-react` and are decorative (`aria-hidden`); the label carries the
meaning for assistive technology. Unknown values fall back to a neutral `Info` or the raw
string instead of throwing.

The rule is checked in two places: unit tests assert the label and the icon for each badge
(`badges.test.tsx`), and component-level axe checks (`web/src/test/a11y.test.tsx`, helper in
`web/src/test/axe.ts`) fail on serious or critical violations. The page-structure axe rules
are off there because a component render has no `<html>` or `<main>`; the layouts and the
Playwright run cover them.

## Primitives

`web/src/components/ui/` holds the vendored shadcn/ui components: `badge`, `button`,
`dialog`, `dropdown-menu`, `form`, `input`, `label`, `select`, `sonner`, `table` and
`tabs`. They use the `new-york` style on the `slate` base colour, CSS variables for theming
and `lucide` for icons (`components.json`). The behaviour comes from Radix UI; the look comes
from the tokens above.

- **Variants** are declared with `class-variance-authority`. `Button` has the variants
  `default`, `destructive`, `outline`, `secondary`, `ghost` and `link`, and the sizes
  `default`, `sm`, `lg` and `icon`. `Badge` has `default`, `secondary`, `destructive` and
  `outline`; the severity, status and mode badges all use `outline` plus colour classes.
- **Class merging** goes through `cn()` (`clsx` + `tailwind-merge`), so a caller's
  `className` overrides a variant's classes predictably.
- **They are vendored**, not a dependency: the source is copied into the repo and owned
  here. New ones are added with `pnpm dlx shadcn@latest add <name>` from `web/`.
- **Six local edits survive an update only if re-applied.** Running `shadcn add <name>
  --overwrite` would undo them; `web/src/components/ui/accessibility.test.tsx` and
  `web/src/components/ui/button.test.tsx` fail if it does.
  1. **Highlight ring** (`dropdown-menu`, `select`): the highlighted item gets
     `ring-2 ring-ring ring-inset`. The shadcn default is a `bg-accent` fill alone, which is
     1.10:1 against the menu in the light theme and 1.37:1 in the dark one; a keyboard user
     could not tell which item was focused (WCAG 2.4.7, 1.4.11 ask for 3:1). It is a `ring`,
     not an `outline`: the item carries `outline-none`, and in Tailwind v4 that stores the
     outline style as `none` in a variable, so a later `outline-2` never shows.
  2. **2 px focus ring** (`button`, `input`, `select` trigger): `ring-2` instead of shadcn's
     `ring-1`, so every control shows the same, easier-to-see ring.
  3. **44 px close button** (`dialog`): `p-3.5 -m-3.5` grows the target from 16 px to 44 px
     and leaves the icon where it was (the WCAG 2.2 minimum is 24 px; 44 px is the touch
     recommendation).
  4. **Scroll region** (`table`): the `label` prop turns the wrapper into a labelled,
     focusable `region`, and `containerClassName` puts the border on that one scroller. A
     scroll container with no focusable child cannot be scrolled from the keyboard, and two
     nested scrollers trap the wheel. Pass `label` to every table that can be wider than the
     screen.
  5. **Transparent border on filled buttons** (`button`, variants `default`, `destructive`
     and `secondary`): `border border-transparent`, invisible in every theme, is the edge
     Windows high contrast draws once it drops the fill; without it the button reads as plain
     text in that mode.
  6. **14 px small buttons** (`button`, size `sm`): the size keeps its 32 px height but drops
     shadcn's `text-xs`, so the nav, Log out and the scan actions read at the 14 px of the rest
     of the dashboard instead of 12 px.

## Windows high contrast

In forced-colours mode the browser repaints every colour with a system colour and drops
`box-shadow`. Three things in the UI were made of those alone: the focus ring of every control
(a `ring` next to `outline-none`), the highlighted item of a menu or select (a fill plus a
ring) and the current page in the nav (a fill). The `@media (forced-colors: active)` block in
`globals.css` gives them an outline in `Highlight`, and paints `aria-current="page"` with
`Highlight` / `HighlightText`. It is unlayered, so it wins over `outline-none` in any
component, including new ones; a control that shows focus only by `ring` needs nothing more.
`globals.test.ts` pins the block, and the transparent border above keeps the filled buttons'
edge.

## Where a new colour has to be declared

A new colour token exists in three places in `globals.css`: the light value on `:root`, the
dark value inside the `prefers-color-scheme` block, and the `--color-*` mapping in
`@theme inline`. Components then use it through a utility (`bg-<name>`, `text-<name>`);
a raw Tailwind colour such as `emerald-600` bypasses the dark set.
