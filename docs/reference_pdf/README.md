# Detection module reference PDF #

The Detection Module Reference PDF is generated output. It is built in CI by
`.github/workflows/reference-docs.yml`, attached to every GitHub release, and
available as a workflow artifact on every run. It is not committed.

## Source of truth ##

- `module_reference_data.json` holds one entry per detection module. Edit it to
  change a module's description, limitations, or value rating.
- `build_reference_pdf.py` holds the front matter, the Zeek log-tier table, and
  the layout.
- `backend/tests/test_reference_pdf_data.py` fails when the module list here
  drifts from `backend/reference/module_registry_snapshot.json`, so adding,
  removing, or renaming a detector requires updating the JSON.

## Build locally ##

```bash
pip install -r docs/reference_pdf/requirements.txt
python docs/reference_pdf/build_reference_pdf.py
python docs/reference_pdf/verify_reference_pdf.py \
  docs/reference_pdf/eleVADR_detection_module_reference_updated.pdf
```

The default output file is ignored by git.

## Historical scripts ##

`apply_redlines.py` and `apply_values.py` were one-off migrations that produced
the current JSON from an earlier extraction. They reference scratch paths and
should not be rerun; `PDF_reference_redlines.md` records the edits they made.
