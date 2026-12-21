# Bundled UI messages

`catalog::render` formats bundled English, Arabic, Bengali and French
[Fluent](https://projectfluent.org/) catalogs for the document-upload UI.
It uses numeric plurals, preserves isolation around interpolated values,
and falls back per string. Apply the returned language and direction to the
text element; render the output as plain text rather than HTML.

The regression suite parses every checked-in catalog and measures the
actual gzip payload against a 15,000-byte budget. This covers these four
catalogs only, not application scripts or the eventual full translation set.
These bundled strings do not read tenant override metadata or make regional
compliance determinations. Authenticated override delivery, integration
with a production UI, and replacement of caller-supplied size claims in
the existing tenant override contract remain separate work.
