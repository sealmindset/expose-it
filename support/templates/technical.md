# <Zone> names: technical companion

<!-- For the people who act on it. Thorough: every measurement, the terms used properly. Answers what is the problem,
     where it is (every name, by the identifier its owner acts on) and how we address it. Findings that need different
     fixes are counted apart. The four generated tables below are rewritten by the build from the data (blocks.py):
     write around them, never inside them. Never name a local folder, drive or file: say where a reader looks in our
     own systems (the console, the workspace, the query) and what to expect there. -->

**/expose-it <version>.** Run of <date>: <what was asked>, a <N>-day window.

## Summary

<!-- Three to five sentences: the headline counts and the one thing to do first. -->

<!-- expose-it:counts -->
<!-- /expose-it:counts -->

## What was read

<!-- Each source, what it can and cannot show, the window, the vantage of any port check (an inside view, not the
     internet's), and the rule that decides each state (references/states.md, in your own words). -->

<!-- expose-it:coverage -->
<!-- /expose-it:coverage -->

## What is the problem

<!-- By state: what ALIVE, PARKED, DANGLING and NOT PROVEN each mean here, with the counts, and what each one risks.
     IIS, OS, hostname and exposure for the ALIVE names; who connected and who signed in. -->

## Where it is

<!-- Every name, by state, with its evidence and where to look for it. The table is generated. -->

<!-- expose-it:findings -->
<!-- /expose-it:findings -->

## How we address it

<!-- One fix per kind of finding, counted apart: DANGLING public names (remove the record), PARKED names (remove or
     point back), internet-facing IIS (confirm need, patch, restrict), live hosts without a sensor (onboard), NOT PROVEN
     (the check that settles each group). Owners by team. -->

## Gaps and what closes each

<!-- Every gap, what it leaves unanswered, and the exact access that closes it. The table is generated. -->

<!-- expose-it:gaps -->
<!-- /expose-it:gaps -->
