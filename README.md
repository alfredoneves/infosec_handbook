# InfoSec Analyst Handbook

A lightweight, local web application for tracking security safeguards based on **CIS Controls v8.1**, with relevant **MITRE ATT&CK** techniques and TTP context.

The handbook includes a custom **Control 0 – Physical Security** baseline, followed by the existing CIS control sections.

## Features

- Browse and search controls, safeguards, and ATT&CK references.
- Track implementation status and checklist progress.
- Record notes, action plans, owners, and evidence.
- Attach image evidence to individual controls.
- Automatically save project data locally.
- Export and import project data as JSON.

## Requirements

- Python 3.8 or later
- No third-party Python packages required (standard library only)
- A modern web browser

## Getting started

1. Clone or download this repository.
2. Open a terminal in the repository directory.
3. Run:

   ```bash
   python3 infosec_handbook.py
   ```

4. The application opens automatically at:

   http://127.0.0.1:8765

If the browser does not open automatically, copy the address above into your browser.

To stop the application, return to the terminal and press `Ctrl+C`.

## Project data and backups

The application stores its working data in `cis_controls_project.json`, in the same directory as `infosec_handbook.py`. This file is created automatically when the application saves data.

You can also use **Export project** and **Import project** in the application to create or restore a JSON backup. Keep a backup of this file if you need to preserve your assessment history, notes, statuses, or attached evidence.

## Notes

- The application binds to `127.0.0.1` by default, so it is intended for local use on the computer where it is running.
- **Control 0 – Physical Security** is a custom foundational baseline; it is not an official numbered CIS Control.
- ATT&CK entries provide relevant technique/TTP context. They are not a complete mapping of the MITRE ATT&CK framework and should not be treated as a substitute for a formal threat assessment.
- The handbook is an assessment aid. Validate applicability and implementation evidence against your organization's policies, environment, and compliance requirements.
