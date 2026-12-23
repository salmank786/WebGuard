# WebGuard 3.14 - 2030 is the single template

## Changed
- The dashboard always uses the **2030** template (floating glass sidebar, rounded cards). There is no theme button and no
  "Change theme" command-bar entry; a theme saved in the browser by an older version is ignored.
- The sidebar now stays **expanded with labels** (it no longer collapses to icons or floats over the page content).
  Rules in `static/css/theme-2030.css`; the content is padded to match.
- Table rows no longer use the old bright blue stripes in this template.
- `static/js/theme.js` removed; the other theme stylesheets remain in `static/css/` but are not used.
