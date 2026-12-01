# SecureVault — Private by design

## Research scope
Screened portfolio and gallery descriptions, product guidance and design system
documentation. This is not a claim of independently rendering dozens of sites.
References: [Awwwards interactive gallery](https://www.awwwards.com/websites/web-interactive/),
[Webflow Awwwards collection](https://webflow.com/made-in-webflow/awwwards),
[portfolio award tracker](https://teasertrack.cc/websites),
[Linear design refresh](https://linear.app/now/behind-the-latest-design-refresh),
[1Password Windows](https://support.1password.com/getting-started-windows/),
[Bitwarden health](https://bitwarden.com/help/reports/),
[Carbon data table](https://www.carbondesignsystem.com/building-blocks/core/components/data-table/guidelines),
[Atlassian foundations](https://atlassian.design/foundations),
[Apple motion](https://developer.apple.com/design/human-interface-guidelines/motion),
[web.dev accessibility](https://web.dev/learn/design/accessibility).

Portfolio references screened in gallery descriptions include Times Two,
Jesper Landberg, Meer Mohsin, bleibtgleich, Gil Huybrecht, PI Pensatori
Irrazionali, LxL Creative, Warm & Fuzzy, Gionatan Nese, and Locomotive L.I.S.A.
Transfer graphic composition, deliberate typography, finite reveal, clear
navigation, and recognizable identity. Do not copy assets or introduce
scroll hijacking, persistent animation, or WebGL to credential operations.

## Rules
Porcelain #FFFFFF, limestone #F2F1ED, ink #202435, slate #526071,
ultramarine #3549A5, dark indigo #212B53, pale indigo #E8EBFA,
border #D5D8E0. Accent denotes action or selection, not security certification.
Use one native font family; hierarchy via size, weight and spacing.
Use native focusable controls, visible selection and textual status.
Separate decorative locked screen from working dashboard.
Use direct counts with clear overlap rules, no invented health score.
Clicking a metric filters real rows; combine search and category.
Default animation off; explicit optional finite art only, no sensitive data
in art. Cancel callbacks on lock; never animate or delay session expiry.
No remote fonts, telemetry, secrets in screenshot fixtures, or hosted vault.
Test wide and compact desktop layouts, keyboard, filter counts, backup,
expiry and masking. Human visual/accessibility review is still required.

## Iteration after first screenshots
The first native screenshot showed a clear lock-screen concept, but the
workspace still resembled a generic form. Second pass adds an indigo product
bar, two-line direct metric controls, a labeled review-distribution strip,
textual flagged rows and explicit new/edit mode. The chart uses the union of
short and reused counts, never adds overlapping counts. Native Tk controls
remain intentionally available for focus and keyboard operation. Review the
new screenshots at both window sizes before any visual score uplift.

## Compact layout repair
The second screenshot still clipped the primary save action at 800×650.
Move the action into a reserved footer and use a compact two-column native
form. Equal-height metric controls remove selection-induced layout shift.
Regression checks now verify requested control heights, visibility and
window bounds for the actual save, reveal and generate controls (not just
password input). Inspect the new screenshot before release.

The third compact render confirmed the save action is fully visible, but
showed a clipped result count below the table. Reserve the count in a bottom
footer before packing the flexible table. Check its requested height as
well as the editor footer and exercise the empty-search result at 800×650.
