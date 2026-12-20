# EndpointOps changelog

What changed in each release, newest first. Earlier releases are not listed.

## v26.12.24 - Windows vulnerability fixes stay visible

**Windows findings show their fixed build again.** A Windows vulnerability could show "No fix yet" even though Microsoft had published a fixed build: a later lookup of the same CVE from another source replaced the stored fix with an empty one. A fix recorded by one source is now kept when another source has none, and sits beside that source's own fix. The next vulnerability scan restores the fixed builds that had been cleared.

**"Fix this endpoint" tells a server problem from a network problem.** When an endpoint cannot find or trust the server, the button now checks the server's own public address from the server itself and says whether the fault is on the server or on the endpoint's network.

**Re-running the installer keeps what you turned on.** Running the server installer again without the enable options no longer switches off the update broker, scheduled backup or app discovery that were already on.

**The agent no longer reports a false critical on its install folder.** A correctly locked-down install folder was being reported as a problem at every check-in. This ships in the agent.

**The raw configuration dialog explains each setting.** Under the JSON, every known setting is listed with what it does and what changing it risks, and the find box narrows that list too.

**Queued jobs can be seen and cancelled.** The "queued jobs not yet cleared" dialog on Core Status now lists each job with its target and lets an administrator cancel it with a reason; the cancellation is recorded in the audit log.

**Three more plain-language causes in "Fix this endpoint".** A blocked install folder, a WinGet timeout and a licence problem now each say what happened and what to do next.

**A used execution ticket is replaced instead of served again.** When an endpoint reports that a Conform ticket was already used, the server drops it so a fresh one is issued, rather than retrying the same one.

**No more console error on Settings pages.** An unknown page name in the panel-layout lookup no longer returns an error.

## v26.12.23 - VulnCheck token is picked up after saving

**VulnCheck NVD++ now starts working as soon as the token is saved.** A token saved from Settings or the setup wizard was stored correctly, but a server whose configuration did not yet list a token file reported VulnCheck as not configured and did not use it. The server now reads the default token location when the configuration does not name one, and new configurations name it.

## v26.12.22 - Animated progress in maintenance dialogs

**Progress you can see moving.** The Update to latest, toolkit update, restart, backup and restore dialogs now show a spinning marker on the step that is running and a tick that pops in when a step finishes, the same as Deploy agents. People who ask their system for reduced motion see no movement.

## v26.12.21 - More accurate vulnerability matching

**Patching now explains itself.** With Conform, an endpoint's Vulnerabilities tab now says whether patching will fix its findings: patching off (with Turn on patching and Create a policy), on and waiting for the next run (naming any N-1 delay), or the endpoint has gone silent.

**Optional VulnCheck token.** Add a free VulnCheck community token under Settings, Vulnerability scanning, or in the setup wizard, and the scan also uses VulnCheck NVD++ for advisories NVD has not analysed. The token is stored encrypted and never shown again. Scanning works without it.

**The fix shown is the fix for that endpoint.** A finding now shows the update that fixes the version installed on that endpoint. Before, a product that is serviced in several branches (.NET 8, 9 and 10, for example) could show another branch's fix, such as 8.0.32 for a 10.0 install. A finding with no fix published for its own branch now says there is none, instead of suggesting a different branch.

**Fewer advisories left undecided.** NVD writes some old versions with words after the number (VLC 0.4.3-ac3). One of those used to leave a whole advisory open as "version cannot be read". The numbers at the front now decide it whenever they differ from the installed version; an advisory stays open only when the words after the number would change the answer.

**A second source for what NVD cannot settle.** Where NVD gives no usable version range, Core now reads the vendor's own statement and the data CISA adds from the public CVE List, for those advisories only, and uses it to decide. If sources disagree, the vendor's record wins and the disagreement is kept. The Vulnerabilities coverage tile shows how many advisories were read and why a read failed. This needs no key. Set `VulnerabilityScanning.KnowledgeBase.OtherSources` to `false` to switch it off.

**Products no source tracks are listed apart.** Software that NVD has no record of is no longer counted as waiting for a decision. It is listed under "Not tracked by any public source", with a button to map it by hand if you rely on it.

**Core Status graphs say why they are empty.** If the recorder timer is not installed or not running, the graph says so and gives the command to fix it, instead of saying a sample is recorded every minute.

## v26.12.20 - Policy exceptions, calmer motion and Core Status detail

*20 December 2026*

**Conform policy exceptions.** A Conform policy can now leave out specific tags and groups. On the Where step, add an exception to apply a policy to all endpoints, a tag or a group, except those tagged `engineering` or in group `Lab`. The wizard shows how many endpoints the policy reaches once exceptions are taken off ("This reaches 212 endpoints (38 excluded)"), and warns when an exception matches no endpoint or cancels the whole scope, with the fix named. The Review step states the exceptions in plain words and shows the policy exactly as it will be signed. Before you sign, the wizard warns if another policy sets the same package to the opposite state on endpoints this one also reaches. An endpoint that leaves an exception receives the policy at its next check-in; moving into or out of an exception never undoes anything already installed or removed. Update Core before storing a policy that has exceptions, because an older Core cannot verify it and refuses it.

**Motion.** Dialogs open with a short fade and a gentle rise and close faster. Confirmation messages slide in and fade out. A new enrollment token appears with a brief highlight, and a removed one closes up smoothly. A figure that changes after an action briefly shows a blue edge. Generating an enrollment package shows each step working, and the button says "Generating package" while it runs. Advanced and Details sections open and close smoothly. If your system is set to reduce motion, none of this animates.

**Core Status.** Graphs now open on the last 24 hours of recorded history, with no need to pick a range first. Choose the CPU, Memory, Disk or Network tile to open a detail view with a larger graph, a range and scale choice, Now, Average, Lowest and Peak figures, and a hover readout of any point on the graph. If nothing has been recorded yet, or the history can't be read, the detail view says why and what to do, and offers Retry.

**Dialogs.** Dialog text and controls no longer sit against the dialog edge.

## v26.12.19 - A guided tour, one-page reports and a simpler tray icon

*19 December 2026*

**Escrow wizard.** The last screen now lists the Core Settings steps first, as a numbered list: set the Escrow public key file, tick Escrow BitLocker recovery keys and save, then check the fingerprint. The copy commands follow, so a short window no longer hides the steps that switch escrow on. When you sign in to the Core as root, the commands no longer start with sudo; other logins keep it.

**Settings menu.** The Settings list now looks and aligns like the other page menus: each section is a tile with its icon, name and a one-line status, and the left edge shows whether it is healthy, needs attention or has a problem. The two rows that only linked to other pages, Advanced standard settings and Scheduled tasks, are removed; both remain on their own pages in the main menu. Search and the Settings that match results are unchanged.

**One-page reports.** The five PDF reports are now a single white A4 page each, built to be read in a minute and printed as they are: the Executive summary, the Weekly health report, a new Vulnerability brief, the Framework evidence report (Essential Eight, CIS and POPIA) and a new Single endpoint brief. Every page opens with one sentence that gives the verdict, then four numbers with how each changed since the previous period, then at most three items under **Needs a decision**, each saying what is wrong, which endpoints or items it affects and where to fix it. After that only the exceptions are listed: endpoints with the same problem share one row, anything left out is pointed to the CSV export, and a quiet week says so in one line. Anything unusual is called out, such as 171 fixes on a single endpoint. A check that has not reported is shown as **Not measured**, which is a gap in measurement and not a failure, and the framework report keeps its line saying it is configuration evidence and not an assessment or certificate.

**Vulnerability brief settings.** What counts as mattering and the targets are now settings under Settings, Dashboard: **Patched target (%)** (default 95), **Days to fix** (default 14), **Lowest severity that matters** (default High) and **Must be known to be exploited** (default on). Whether a flaw can be reached on each endpoint is not measured, so the brief says so. **Download vulnerability brief** is on the Reports page next to the fleet PDF, and the Single endpoint brief is at `/api/reports/endpoint-brief.pdf?name=<endpoint>`; the Weekly health and fleet PDF downloads keep their usual buttons. The hardware inventory page was removed from the fleet PDF; the CSV export still carries every hardware column.

**Tray companion.** Clicking the tray icon opens a status card: one plain status, what happens next, whether the computer meets your organisation's requirements, the last check-in and up to three buttons. Check in now is always there, Open update prompt appears only while an update is waiting, and Contact service desk appears only when a service desk address is set. Right-click shows just Get help, About and Exit. Windows and macOS open the card on a left click. Linux tray icons cannot report a plain click, so there the card opens from the first menu entry, Show status card, or with a middle click. The card and menu follow the system dark or light theme, stay sharp on high-resolution screens, and use your Branding company name, logo and accent colour (set the accent under Settings, Branding). Check in now asks you to confirm, then says what happened and, if it could not start, what to do next. It now works for standard users on Windows through the request processor, which checks who sent the request and allows one a minute. Status reads Success, or the real cause in plain words, such as the server certificate not being trusted or the server's name not resolving, with the next step. Every platform shows the restart-needed notice, and macOS now detects a pending restart from Apple's update list. Windows can also show notifications for a restart needed, updates waiting and a finished check-in; turn them off with Show Windows notifications under Settings, Tray companion. Contact service desk and Get help open an email that is already addressed and filled in with the computer name and its current status, using the same address as the user prompt (now also under Settings, Tray companion). Open dashboard, Open latest log and Run updates now are gone from the tray, and the settings Allow manual update request, Allow Open Dashboard, Dashboard URL and Allow Open Logs are retired. A configuration that still contains them keeps working. This needs the v26.12.19 agent release on each endpoint.

**Product tour.** A guided walk through the console, about four minutes long. The page dims, the part being explained is highlighted with a soft blue glow, and a small card explains what it is for. It covers navigation, the Overview, endpoints and the endpoint dialog, deploying agents, policies and the Conform Signer (described only, you never type a key), software rules, vulnerabilities, reports, cache and proxy nodes, Settings, backup and restore, the logs and Help. Use Next and Back or the arrow keys, pick a chapter from the Chapters list, and leave at any time with Esc. Nothing is changed while you tour. Start it from **Product tour** at the top of the Guided setup menu, from the card on Help & guides, or accept the offer when Set up Core finishes. Choose **Not now** and it is not offered again for your account; the menu row and the Help card stay. Pages your role, mode or licence does not offer are left out, and the card always stays fully inside the window, at any size.

**Hover glow.** Tiles, cards and setting rows now glow softly when you point at them or move to them with the keyboard, in the same blue as the tour, and the glow follows the shape of the tile. Table rows keep their plain highlight. With reduced motion the glow is a thin ring that appears at once, and with increased contrast it is off so the standard focus outline stands alone.

## v26.12.18 - A consistent Bridge layout and recorded history for the graphs

*18 December 2026*

**The same layout on every page.** Pages with several sections now share one pattern: a column of status tiles on the left acts as that page's menu, and the selected tile fills the rest of the page. The worst state is selected first. Needs attention, Core status, Deploy agents, Policies, Vulnerabilities, Compliance, Reports, Cache & proxy nodes and WinGet and scheduled task all work this way. Anything you can click for detail opens a dialog, and dialogs come in two standard sizes, small and large. On narrow windows the tiles wrap into a grid instead of running off the page.

**A calmer main menu.** The menu groups pages under Operate, Manage, Infrastructure and Records, with Settings and Help at the bottom. It still opens over the page without resizing it. **Cache & proxy nodes** has its own entry under Infrastructure, with a fixed row of status figures that keeps its size whichever tile is selected.

**Settings and Help in one place each.** Settings is a single page with a section list on the left and Save at the top right of the section. Help is a document list with a reader beside it, and About is one of its sections.

**Endpoint details in a large dialog.** Opening an endpoint shows its sections in a list on the left and one section at a time on the right, with package names shown as readable text.

**Vulnerability counts agree.** The Overview, the Vulnerabilities page and the endpoint dialog now count the same thing: distinct advisories. Reading findings also takes in up to 10,000 rows from the server.

**Graphs start with history.** The Core records its own CPU, memory, disk, network and fleet figures every minute, whether or not a page is open. Core status has a graph range (Live, 1 hour, 24 hours, 7 days, 30 days) and says where the recorded history begins. **Graph history retention (days)** in Settings sets how long it is kept; the default is 90 and 0 keeps it indefinitely.

## v26.12.17 - Set up recovery-key escrow without a command line

*17 December 2026*

**Recovery-key escrow has a setup wizard.** The Conform Signer now has a **Recovery-key escrow** button that creates the escrow key pair for you, so turning escrow on no longer needs a command from a separate guide. It asks for the passphrase in its own window, makes the public key and the passphrase-wrapped private key, shows the fingerprint to compare with your Core, and will not continue until you have made a verified second copy of the wrapped key away from the Core. Its last screen prints the exact commands that put both files on your Core. It never overwrites an existing key pair, and it works without a policy-signing key: start the Signer with `--escrow` to open only the wizard.

**The escrow checklist points at it.** On **Recovery keys**, **Set up escrow** now sends you to the wizard and tells you where to get the Signer, instead of pointing at a key-custody document.
## v26.12.16 - One layout, hands-off vulnerability matching and safer agent updates

*12 December 2026*

**Update failures are visible where you look.** Opening an endpoint from the inventory now shows when its last agent update did not apply, with the cause and the next step, instead of reporting it as healthy. In the staged rollout dialog a ring is marked passed only when every endpoint in it updated; otherwise it shows how many failed or have not updated, and what to do. Duplicate tags are shown once, waiting-for-approval ages read "just now" or "2 minutes ago", the enrollment-token warning says what to do about tokens that expire within 24 hours, and the server-health band clears a paused-rollout line as soon as the rollout is resumed or halted.

**Run scan now on a new server.** When no advisories are recorded yet and coverage is incomplete, for example on a server that has not downloaded its security catalogues, the Vulnerabilities page now offers Run scan now and Refresh KEV now. Before, the page named the problem but offered only Scanner settings.

**One layout.** The Bridge layout is now the only layout. The Default and Dead Reckoning looks and the layout picker are gone; **Appearance** keeps the light and dark choice. The page no longer flashes the old layout, a placeholder version number or the wrong deployment mode when you refresh: it remembers the last mode, version and pages for each server and draws those first, shows grey placeholders on a first visit and fills them in without the page moving, and if the server cannot be reached it says so and offers Retry. The sign-in page uses the same look.

**Vulnerability matching that resolves itself.** EndpointOps now works out which vulnerability-database product each installed program is, without an administrator mapping it by hand. It uses the publisher, a built-in catalogue, the WinGet catalogue and the NVD product dictionary, retries lookups that fail, and rechecks lookups that found nothing. Four-part Windows versions, patch letters, release candidates and similar version styles now compare correctly. Drivers, SDK parts and Office components are counted separately as out of scope. A product that still needs a decision is listed on the Vulnerabilities page with the closest match, why, and what to do. The scan timer is now always on, and the vulnerability data refreshes every six hours.

**Known-exploited catalogue.** The daily CISA catalogue refresh could not open the server's database and failed every time. It now works.

**Vulnerability coverage, easier to act on.**
- **Run scan now** starts a fleet scan from the Vulnerabilities page (administrators; asks for your authenticator code when step-up is on) and shows whether it is queued, running, finished or failed, with the cause and what to do.
- **Map or approve** opens the suggestion for that product, highlighted, or tells you none exists yet and what to do. Approving a suggestion now recalculates coverage straight away instead of waiting up to six hours, and says so while it runs.
- The products table shows "Closest match" and "Why not identified" from the same information, and the action stays on screen on narrower windows.
- The known-exploited catalogue shows how many entries it holds, when it was last refreshed and, if the last refresh failed, why and what to check. **Refresh KEV now** runs it on demand.

**Roles can use their own pages.** A Patch Admin can now open and save Update Options and WinGet from Settings; before, only Overview and Help worked for that role. It reads and saves only the update-policy sections, so it still cannot change sign-in, trust or the rest of the configuration, and every save is recorded in the audit log. A Standard Admin can now open Deploy and see the enrollment status it needs.

**Clearer logs and saves.** An agent report whose update failed now appears in Agent Logs as an error with its cause and next step instead of "Report received: status=Success". Saving a setting section that EndpointOps does not know is refused with a plain message instead of being stored (and later stopping the configurator from opening the file). Uploading a signed trust approval no longer shows a "failed:4" nudge result when the server picked the file up as normal.

**Safer agent updates.**
- A staged rollout that you halt now keeps the build back from every endpoint instead of releasing it to all of them.
- An update that fails on an endpoint is now recorded with a plain cause and next step. Three failures pause the rollout, and widening a ring that has failures asks you to confirm first.
- Approved fleet jobs are now applied. A permissions problem had left them unread.
- The staged rollout and Pause all updates dialogs read the server each time they open, so they no longer show an earlier "No staged rollout is active" while one is running. If the read fails they say so and mark what they show as possibly out of date.
- Finished update and uninstall jobs clear themselves, and the Overview shows what is still in flight.
- Starting a rollout while one is running, or with a version the server cannot offer, is refused.

**Updates keep your allowlist.** Toolkit updates now add any new operations to the privileged helper's allowlist without changing entries you have tightened, so a server upgraded in place no longer needs a manual edit. The first time the Core starts after such an upgrade it also asks the maintenance broker to add them, so no step on the server is needed.

**Updates keep your allowlist the first time too.** On a server upgraded from the previous release, the allowlist is now completed as soon as the web service starts after the update, so Run scan now and the other new actions work straight away instead of being refused until some other maintenance action happened to run. The same step turns on the vulnerability scan timer and the other always-on timers that the previous release's updater could not enable, so scheduled scans run after the upgrade too. The web service itself still has no right to start maintenance; the service definition asks for it as root.

**Older releases are refused when you name them, too.** Updating to a specific older version, or applying an older ZIP, is now refused with a plain message when downgrades are not allowed on the server, the same as the latest-release update already did. Re-applying the installed version still works. If you do allow a rollback on purpose, each one is recorded as a warning in the toolkit update log.

**Dependency update runs again.** Starting a dependency update from the Core was refused with "Operation field is missing or blank". It is queued correctly now. A request skipped because a maintenance run finished a few minutes earlier is no longer reported as a failed run; the status page says it was skipped for the cooldown and when to ask again.

**Status colours match the state.** Counts of zero are no longer drawn as alarms, the This server row waits for its checks before it shows a colour, and nothing shows green until it has been checked.

**Guided setup lists every wizard.** The menu now includes each Set up Core step, the diagnostic wizard and the log destination setup, and shows why a wizard is unavailable instead of hiding it.

**Reorder pinned pages.** Drag a pinned page, or use the move buttons or Alt with the arrow keys. The order is saved to your account.

**Consistent dialogs and a tidier layout.** Every dialog now has one of three widths, a Close button and a single main action. Rail headings stay on one line, empty pages say why and what to do, and cards line up.

**Install-folder warning.** The agent no longer logs a critical message when its install folder was repaired. A folder under a user profile or OneDrive gets one warning a day that says how to move it.

**Rotate your signing key from the browser.** To replace a trusted signing key, open the Conform Signer and choose **Approve a key change**. It signs the request with your current key and you upload the file in the **Signing key** step. The server checks the signature itself against the key it already trusts, so no one has to log in to the server. The approval expires within the hour and works once.

**Trust your first key at install.** The installer can ask for the Conform Signer's key fingerprint. If you give it one, the first key you trust from the setup wizard is accepted automatically when its fingerprint matches. On a server that is already installed, run `sudo bash /opt/endpointops-app/Server/pin-conform-signer-fingerprint.sh <fingerprint>` once. Leave it out and the first key is approved on the server console as before.

**Simpler console approval.** The approval command no longer has a placeholder to fill in and uses the account you are logged in with. If a request was skipped, the wizard now says why and what to do.

**Approved requests are no longer skipped.** A trust request approved within 15 minutes of another maintenance run was skipped and used up. Trust and fleet-job requests that a person has approved now run straight away.

**Release key shows as trusted.** Core Status no longer reports the toolkit update trust file as empty when it holds the EndpointOps release key.

**A cache node can no longer sit unpinned without telling you.** A node only works for cache management once this server has pinned its certificate. Cache & proxy nodes now marks any node that is not trusted yet, in plain words, with **Fetch & pin now** next to it, the node's own dialog opens with the same button at the top instead of under Deep Dive, and Needs attention and the server health band list the node until it is pinned. The Add a cache node wizard ends with a **Trust the node** step: a node installed over SSH is pinned for you, and a downloaded package is pinned from the same dialog once you have run install-example.sh. When the server refuses a cache call, the panels now say whether the node is not pinned, its certificate changed, or it rejected the management token, and offer the fix, instead of showing a bare 403.

**Upgrading.** Update as usual, then run the installer again so the server accepts the new operation, and download the new Conform Signer.

## v26.12.13 - Updates work on a fresh install, and a simpler setup

*12 December 2026*

**Update to latest works out of the box.** The installer now sets the public EndpointOps repository as the update source and pins the EndpointOps release key, so **Update to latest (verified)** no longer stops with "Git-based toolkit updates are not configured". On a server that was installed earlier, run `sudo bash /opt/endpointops-app/Server/pin-toolkit-update-source.sh` once on the server console, then update.

**Trust your signing key from the setup wizard.** The **Signing key** step now reads the key from the Conform Signer, shows its fingerprint, and asks you to confirm it matches. The request then waits for a person with root access on the server to approve it with `Create-RootApproval.py`, which shows the same fingerprint to compare. The step checks the result afterwards, and if a different key is already trusted it names both and asks before replacing it.

**One setup, not two.** The first-run wizard before sign-in now asks only for the server address, the HTTPS certificate and the administrator account. Company name and logo, vulnerability scanning, installing the proxy and cache on this server, and your first agent package moved into the setup wizard that opens after you sign in. Each step is ticked to begin with and has a test button.

**Conform Signer works behind a proxy.** You can now change the Core URL in the signer's own window, so it no longer depends on a file you have to create by hand. `https://example.com` and `https://example.com:443` are treated as the same address. When the signer refuses a page, it shows both addresses and what to change, and Core's Conform page says the same. Download the new signer and, if you had set a Core URL with a port that browsers do not use, change it once.

**Tidier dialogs.** Action buttons in the settings dialogs sit in an even grid, help marks stay beside their labels, and long tables and rows wrap inside the dialog instead of being cut off.

## v26.12.12 - Core Status and a guided setup

*12 December 2026*

**Core Status.** A new **Core Status** page, under Command Center, shows whether each part of this server is working. Each component has a coloured pane: green when it is working, amber when it needs attention, red when it is broken, and grey when it has not been set up. Open a pane to see what is wrong in plain words and what to do about it, with a **Fix now** button where Core can help. The page also shows live CPU, memory, disk and network use for the server, and the latest warnings and errors from Core's own log.

**Set up Core.** A new setup wizard walks you through the things that need a signed-in administrator: your licence, the Conform Signer download, your signing key, the NVD API key, the package cache, and backups. Every step is ticked to begin with. Untick what you want to skip, and test buttons confirm the licence and the signer work. It opens by itself once on a new server, and you can reopen it from Core Status at any time.

**Clearer licence test.** When **Test connection** cannot run, it now says whether the License ID or the API key is missing, and where to add it.

**Overview columns line up.** The two columns under the summary cards are now the same height.

**Installer messages.** The installer and the licence timers now tell you to enter your License ID and API key under Conform, matching the built-in licensing address.

## v26.12.11 - One command to install, and no licensing address to enter

*12 December 2026*

**Install with one command.** On a Proxmox host, or on the Debian or Ubuntu machine that will run the server, run the command in the README as root. It downloads the newest release, checks that the release is signed by the EndpointOps release key and stops if it is not, then starts the installer. On a Proxmox host it offers to create the EndpointOps container. Anywhere else it installs the server directly. The installer also starts correctly when you run it from inside the `Server` folder of a downloaded release.

**The Licensing Authority address is built in.** The Core now always connects to `https://licensing.endpointops.co.za`, so there is no address to enter. Conform licensing needs only your **License ID** and **API key**. The address field is gone from Conform, and the guides and example configurations no longer mention it.

## v26.12.10 - Installer scripts report the right version

*10 December 2026*

**The Proxmox container script and the server installer showed an old version number** (19.26.8.1.1 and 12.26.7.0.7) and could refuse a current release as a mismatch. Both now read the version from the release itself. The installer also records that version as the installed version, so update checks start from the right place.

## v26.12.9 - First-run setup signs you in

*10 December 2026*

**The first-run wizard is shorter.** It no longer asks for a backup passphrase (which could only be skipped), shows an MFA notice, asks Standard or Enterprise again (you choose that when installing the server), offers the Conform signing key or asks you to pin the agent update signing key (the installer already does). Backups, the Conform signer and your own signing key are in Settings and Conform when you want them. Every remaining step is saved and works on first run.

**The first-run wizard no longer locks you out.** On a server set up without a local admin, finishing the wizard ended in an authentication error and the new account could not sign in. The wizard now saves its settings first and creates the admin account last, and creating the first account turns local sign-in on with it.

## v26.12.8 - A new install works from the first minute

*10 December 2026*

**Agent updates work on a new install.** The server installer now pins the release signing key that ships with the version, so you no longer queue and approve a request just to let agents update. The warning about an unpinned key is gone on a new install. Installing with `PIN_RELEASE_SIGNING_KEY=0` skips this if you sign releases with your own key.

**Pin your own signing key from the console.** **Advanced Standard Settings > Agent updates and signing** now has an **Agent update signing keys** panel. It lists the pinned keys and their fingerprints, pins the release key in one click, and takes your own key ID and public certificate. It refuses anything that is not one public certificate and says why. Pinning still ends with one approval command on the server. The old key ID and certificate boxes are gone because saving the form never changed them.

**Enrolment packages work on a new install.** Creating an agent package failed on a fresh server because it uses a self-signed certificate. The package now carries that certificate's fingerprint, and agents trust exactly that certificate.

**Saving the NVD API key works.** Setup failed with a permission error when you entered the key. The secrets folder keeps the access the server needs.

**Endpoints and Needs attention load on a server that also runs the Linux agent.** They failed with a permission error. The server now skips a status folder it cannot read.

**Setup no longer replaces your password.** Reopening the setup wizard from Getting started while signed in used to create the admin account again, which changed its password and signed you out. It now skips the account steps once an admin exists.

**Locked out?** Run one command on the server to set a new password or remove MFA enrolment. The steps are in the new Login and MFA section of the how-to guides, which the sign-in page already pointed to.

**The Linux agent prompt only appears for Enterprise mode.** In Standard mode, the container creation script and the server installer no longer offers to install an agent that would never report.

## v26.12.7 - A new install starts and sets itself up

*10 December 2026*

**A new install now starts.** A server installed fresh would not start, because no agent update signing key was pinned yet, and without a running server there was nowhere to pin one. It now starts and shows a warning that says what to do. Agents still refuse updates until a key is pinned.

**First-run setup saves.** On a server that also had the Linux agent installed, saving the first-run settings failed with a permission error. The installer no longer changes the permissions of the configuration folder or its secrets folder.

**Pin the signing key from setup.** Standard mode setup has a new step, **Agent update signing key**. It shows the key ID and the certificate fingerprint this release ships and queues the request to pin it. A root operator on the server approves it with one command, which the last screen shows. The request expires after 1 hour; reopen the setup wizard to queue it again.

**Fix this endpoint names the cause.** When an endpoint's last report failed, the guided fix and **Why?** now say what went wrong (signature, certificate, DNS, unreachable, a used Conform ticket) and who has to act.

## v26.12.6 - Safer sign-in, agent identity and agent trust

*8 December 2026*

**Safer sign-in and enrolment.** Repeated failed sign-ins and enrolments from one address are now limited as a whole, not only per account, and the tables that track them cannot grow without bound. New enrolment tokens are single-use by default. Resuming a paused fleet or a paused staged rollout now asks for your authenticator code when step-up is on, the same as starting or widening one.

**Broker view in Policies.** Policies > Conform shows which endpoints run the broker, which features each one reports, and what a missing feature means for the policies that need it.

**Set up your site.** You can dismiss the checklist for good. The backup row says why a backup is failing, and a new row appears when agent-update trust needs attention.

**Stalled rollout warning.** The number of days before a staged rollout is called stalled is now a setting in Advanced (default 7).

**Support bundles.** Log text in a support bundle keeps only ordinary words and removes everything else, so names and identifiers cannot leak through.

**Sign-in and agent identity.** With single sign-on, a change to who is allowed, or who is an admin, applies on the next request instead of when the session expires, and an address the provider reports as unverified is refused. Signing in with SSO now needs `Sso.AllowedUsers` or `Sso.AllowedEmailDomains` to be set, so that not every account at the identity provider is let in; sessions that are already open are not cut off. The authenticator set-up link can be used once. An agent's check-in can no longer overwrite another endpoint's record. The approval list shows the address an endpoint enrolled from and the machine ID it claimed. A new setting, `AgentApi.EnforceClientCertificate` (off by default, set in the configuration file), makes endpoints that hold a client certificate use the certificate port. The limit on how many agent-update jobs one admin can queue without approval is now only settable in the configuration file, and agent file paths outside the toolkit folder are ignored. An endpoint that reports another endpoint's name keeps its own name, an enrolment that claims an approved machine's identity waits in the approval list as a replacement, the update proxy an agent picks must be one of your registered proxies, and the macOS agent only primes Homebrew downloads inside the Homebrew owner's own cache. The Linux and macOS agents now check the certificate of a registered update proxy against its pin, the Linux and macOS prompt queue accepts a postpone request only from someone with a login session, the domain Linux agent connects to a plain-http proxy by the address it checked and checks it again before compliance, and a Windows endpoint seals BitLocker recovery keys only to the escrow key it was enrolled with.

**Console page security.** The console page now allows only its own scripts to run, so a script injected into the page is refused by the browser.

**Smaller fixes.** Empty lists on Policies, Deploy and Since you looked now say what to do next. The macOS installer stops waiting as soon as the agent fails to start and says so. Files that hold secrets are created readable by their owner only, from the first moment. The Core page no longer serves files from internal folders. Agents refuse proxy addresses that hide a private IPv4 address inside 6to4 or Teredo.

## v26.12.5 - Numbers that agree, and scans that say what they could not check

*5 December 2026*

This release came out of a full walkthrough of the console, page by page. The theme is that what the console tells you should be true everywhere and honest about its limits. Agents and the signing procedure are unchanged.

**One answer for every count.** Home, Needs attention, the bell, the Policies row and the Needs review dialog now show the same count of issue groups, and they reload when you open the page instead of showing a value up to 30 seconds old. Backups have one answer too: if the backup timer or folder fails, Backup & restore, the Home server row and the health dialog all say "Daily, 7 kept, but not working". The backup taken before toolkit updates has its own row. "Your site is set up" counts the same items on the page and in its dialog, and "Agent updates go out in stages" counts as done when staging is required or a staged rollout is running or finished. A finished rollout leaves the in-progress banner and shows "Finished".

**Scans that say what they could not check.** When the vulnerability scanner could not check everything, it no longer shows a clean result. It says "No advisories found, but coverage is incomplete" and lists the endpoints it skipped and why, on the Vulnerabilities page, the Home card and the endpoint drawer. Windows 10.0.26300 is not yet recognised, so endpoints on that build appear in that list until support is added. The 30-day trend now draws one column per day with a legend, and a drop to zero is labelled as cleared or re-evaluated, not necessarily fixed. Pages that depend on data an agent has not sent, such as Local administrators, say what is missing and what produces it.

**Settings and audit.** A settings dialog now saves only the fields you changed, so a dialog left open can no longer overwrite a setting changed elsewhere. The change history records an entry only when something actually changed. Every failed agent enrolment is now recorded with the reason, address, host name and platform, never the token. The audit view shows one row per administrator action, and a bulk dismissal reads "Resolution case dismiss (N cases)". Refusals from the update signer now say what to do: re-run the installer as root, or add the entry and restart the signer service. The support bundle download checks it is a valid zip before saving.

**Agents behind Cloudflare.** Linux and macOS agents now identify themselves as `EndpointOps-StandardAgent/<version>`. Before, they sent a default that Cloudflare blocks (error 1010), so sites behind Cloudflare could see agents refused. If a proxy still blocks one, the message names Cloudflare 1010 instead of calling it a token problem. The console also sends stricter browser headers now; if your proxy or Cloudflare adds its own Strict-Transport-Security header, remove the duplicate there.

**Layout and forms.** Every settings dialog has the same footer, with Close on the left and Save on the right, enabled once something changes. Forms check your input as you type and say why a control is unavailable: tags explain when manual tags are off, policy IDs and tag names are checked in the dialog, and creating an account with an existing name is refused. The Light and Dark buttons now set the theme you pick. Success banners fade after 15 seconds, Back goes to the parent page, and controls that had no label now have names for screen readers.

## v26.12.4 - Check that EndpointOps is healthy, and one bell

*4 December 2026*

This release adds tools that tell you whether EndpointOps itself is in good shape, new ways to control access, and several reports on your fleet. It also retires the old settings pages.

**Is EndpointOps healthy?** (Settings > Health & support) checks the clock, disk space on the data, log and backup volumes, the scheduled jobs, the update signer, trust files, your licence and how recent your backup is. Each row reads OK, warning, failing, off or unknown, and unknown is never shown as healthy. **Restore rehearsal** (Backup & restore) opens your newest scheduled backup the way a real restore would, reports "Readable: N endpoints, N users" or the step that failed, and always deletes its scratch copy. A **support bundle** gathers versions, selected settings, the health check and the last 100 warnings into a zip. Nothing is built until you press Download, and you can untick any section. A **weekly health report** (Reports, PDF or HTML) shows the conformance trend, the top three causes with a next action, what is expiring, and what Conform fixed this week. Staged rollouts that make no progress for 7 days are now flagged.

**Access and sign-in.** **Active sessions** lists console sign-ins with browser, address and last use, and lets you sign out one session or all others. A **break-glass account** can be designated from your local SuperAdmins; its sign-in is raised as a high-priority audit event, and a health check warns when its credentials go stale. **Read-only API tokens** let scripts read inventory and reports. They last up to 365 days, are shown once, can only read, are rate limited, and every use is audited. All three are off until you set them up.

**Fleet findings.** Endpoints that have gone quiet get a likely reason: credentials rejected, off the network, asleep or agent stopped. New reports cover device age, local administrators, disk space and battery health, all off until you turn them on; disk and battery rows read "Not collected by this agent version" until agents report them. You can export a software bill of materials for any endpoint, and a software watch list flags software you name. End-of-life dates can be loaded from a signed file; until that file is signed, the built-in table is used and the page says so.

**Maintenance windows** (Settings > Agent updates) let you set allowed days and hours per tag. Agents do not follow them yet, so for now they are guidance, and the dialog says so.

**The console.** The two bells in the top bar are now one, listing what needs you, worst first, with a link to Needs attention. The Guided setup menu fits its panel, its two entries are named Deployment setup and Compliance setup, and both work on a phone. The four older settings pages are gone, and Settings now holds everything they did, including Add proxy/cache server, Compare to best practice and View progress for a long maintenance action. A question you answer inside a dialog returns you to that dialog.

## v26.12.3 - A calmer console

*4 December 2026*

The console now follows one pattern: a page is a short list of rows, each with an icon, a title and a one-line status, and a row opens a dialog that holds the detail. Nothing was removed. Every control that existed before is still there, one click deeper.

**Settings and Help hubs.** The Settings hub replaces fourteen settings pages (System, Security, Update options, Cache and proxy nodes, Log forwarding, Branding, Appearance and the rest). Every field keeps its own validation, step-up and reason prompts, because it is the same row moved into a dialog. Press Ctrl K to search settings: it opens the dialog that holds the setting and highlights it. Old links and bookmarks open the hub at the right dialog, and History shows who changed which setting, with Restore. The Help hub replaces eight help pages and draws the guides inside the console.

**Fewer, fuller pages.** Compliance now holds its settings beside its results. Exclusions, Removals and the uninstall list are one page, Software rules. WinGet Apps and Scheduled Tasks are one page, WinGet and scheduled task. Overview is lighter: the fleet map moved to Endpoint Inventory, coverage by control to Compliance, and the activity feed opens from a row.

**Your view.** Each dialog offers Default, Advanced and Deep Dive levels, remembered per dialog, and "Show more" is remembered per administrator on the server, so it follows you between browsers. There is a new graphite dark mode and a refreshed light mode, both checked for contrast. The top bar gains a Needs you bell showing the open-item count, and an avatar with your initials.

**Smaller changes.** A policy past its expiry now reads "Expired". A Tags page that could not load its endpoints says so instead of showing zero counts. Endpoint Inventory has no More menu: Update agent and Uninstall are on the selection bar, and long lists are paged.

## v26.12.2 - What needs you, and what an action will do

*3 December 2026*

This release makes the console tell you three things up front: what needs your attention, why a page is empty, and what an action will do before you commit to it.

**What needs you.** Home opens with **Needs you today**: open reviews, high-risk policies stored in the last 7 days, silent endpoints, and certificates or the licence expiring within 30 days, each linking to where it is handled. A quiet fleet says so in a sentence, and a source that could not be read is named with a Retry. **Your site is N% set up** lists MFA, scheduled backups, log forwarding, staged rollout, the policy-signing key and the Conform licence, with a link to fix each missing item. When the server has a problem, a health banner on every page names the cause and the next step, and stays silent otherwise.

**Honest pages.** Every live page shows how old its data is. Empty pages say why: nothing matches your filters (with Clear filters), the data has not loaded or could not be read (with a Retry), or there is genuinely nothing. Vulnerabilities used to say "No vulnerabilities found" without checking that scanning was on; Tags used to say "No tags yet" when the read had failed.

**Before you act.** The policy wizard says how many endpoints a scope reaches ("This reaches 12 endpoints: 7 Windows, 5 Linux. 2 are offline"), and warns when a scope reaches nobody. The cache-node wizard, the deployment package and the log-destination test show a plan first, and backing out sends nothing. **Fix this endpoint** reads an endpoint and offers likely remedies one at a time, asking before each. **Needs review** groups cases by cause, so "40 endpoints share one cause" is handled with one Dismiss, Try again or Reopen.

**More.** Compare today's compliance with any day in the last 180 days. Vulnerabilities and Reports have saved views and filters that follow you between browsers. Overview shows a week-on-week trend, and an approvals screen made for phones lists held policies with large Approve and Deny buttons. Ctrl K now finds policies, tags, saved views and settings. The look is refined throughout: a visible focus ring, loading placeholders shaped like the content, a Comfortable/Compact toggle, and a phone layout where tables become cards and the rail becomes a bottom bar.

## v26.12.1 - More problems resolved for you

*2 December 2026*

EndpointOps now works on more problems by itself and brings you only the ones that need a decision. These show up in Needs review with the reason, and close when the problem is gone.

**New cases.** A setting that keeps being reverted is now shown with the endpoint, the policy and how often it was set and put back. It closes when a new version of the policy is signed. Health problems become cases too: an endpoint that stopped checking in, a failed or stalled toolkit update, a paused or errored rollout, an unreachable cache node, and an expiring or expired server certificate.

**Vulnerability ranges in build numbers.** For ranges written in a component's build numbers, EndpointOps tests the fields agents already report, records what it tried, and proposes the first match. Needs review shows the proposal with what was checked. Nothing runs on an endpoint and nothing is trusted until you approve it, and approved rules are re-tested on every scan, then withdrawn after three failed re-tests in a row.

**Policy controls.** A Script.Run policy can now set a maximum number of processes and a memory ceiling, enforced by the Windows broker, the component that runs approved actions on an endpoint. Both fields are in the policy wizard; the broker must be rebuilt and signed to enforce them. The high-risk review setting (cooling-off, a second administrator, or no review) can be changed in the console behind step-up, and a banner lists high-risk policies stored in the last seven days. Agents now report what their broker can do, so a policy is held back from a broker that cannot run it, with the reason shown.

**Fixed.** `endpointops-toolkit-update.sh` failed when run from a root shell with an "unexpected EOF" error. It now runs correctly. Updates started from the console were not affected.

## v26.11.13 - Console repair, and Needs review

*28 November 2026*

**Fixed:** the console did not load in v26.11.12. A formatting slip in the script stopped the page from starting. Your data and the server were not affected. Upgrade from v26.11.12 to this version.

**Needs review** lists the cases EndpointOps could not close on its own. Each shows the reason, what would settle it, and the last three actions taken. You can dismiss a case (a reason is required and recorded), reopen a dismissed one, or retry one that gave up. Every change is an audit event. Resolved and in-progress states are never set by hand, so the counts you see always reflect what EndpointOps found.

Deleting an enrollment token that is still live now asks for an authenticator code, as revoking one does. Before, the delete was refused because the prompt never appeared.

## v26.11.12 - The sign-in page matches the console

*28 November 2026*

The sign-in page now follows the console's look: a flat panel, the same type and the same top bar, with the hero artwork unchanged. This release's console does not load, so use v26.11.13 instead.

## v26.11.11 - Safer high-risk policies: scoping limits, a holding period, after-run checks and a staged ramp

*22 November 2026*

Policies that run scripts or update firmware can do the most damage, so this release puts several safeguards around them.

**Firmware updates cannot target the whole fleet.** A Firmware.Update policy must be scoped to a tag, a group or a single agent. The offline signer refuses to sign a fleet-wide one, and the server refuses to store one that was signed another way. The message tells you to scope it and run a canary (a small first group) first. The signer window needs rebuilding to pick up its half of this rule.

**Every high-risk policy is announced, then held.** Storing a Script.Run or Firmware.Update policy records a Security alert in the audit log naming who stored it, the scope, the expiry and, for scripts, the risk band and where the script came from. The script itself is never included. The alert goes to your SIEM with the other audit events. The policy is then held before any endpoint receives it. By default the hold is 60 minutes. Any administrator can cancel a held policy. A different administrator can release it early, after entering a fresh authenticator code. The administrator who submitted it cannot release it. Held policies, with Release and Cancel hold buttons, are on the Conform policies page in both consoles and in the operations strip. `Conform.HighRiskHold` in Raw config sets the mode: `CoolingOff` (with `CoolingOffMinutes`), `SecondApprover` (only a release ends the hold; a site with one administrator cannot use it) or `Off`. Policies stored before this release have no hold.

**Scripts are checked against the endpoint's own protections.** On Windows, the broker reads four things the script cannot report on: the firewall is on in every profile, Defender real-time protection is on, BitLocker protects the system drive, and an EndpointOps scheduled task is registered. If a protection held before the script ran and does not hold afterwards, the run fails and the error names what changed. A policy that changes one on purpose lists it in a new "Protections this script changes on purpose" field in the policy wizard (Firewall, Defender, BitLocker, Agent). Leave it blank for almost every script. The broker must be rebuilt and signed for this check. macOS script runs have no such checks yet.

**Firmware tickets ramp up in stages.** For each Firmware.Update policy, the Licensing Authority first issues tickets to a canary of 3 endpoints, then adds another 25% of the endpoints in scope for every full 24 hours since the first ticket. A new policy version starts from the canary again. Endpoints held back receive no ticket until their turn. This is on by default for firmware and needs the Licensing Authority updated and restarted. The operations strip shows "policy is ramping up" with how many endpoints may run it so far, and Core records an audit event when endpoints are held back.

**EndpointOps stops fighting a setting that something else keeps undoing.** When a setting it fixed has been changed back three runs in a row, the policy is no longer sent to that endpoint, an audit event records "Conform policy keeps being reverted: stopped retrying", and the endpoint's Conform tab explains that something on the endpoint, such as Group Policy, a management tool, a script or a security product, keeps reverting it. Find what is doing it, or sign a new version to start again.

**Smaller changes.** Dynamic tag rules gained "version older than" and "version newer than", so a rule can tag, for example, a BIOS older than 1.20 and a policy can target that tag. The navigation entry "Scheduled Task" is now "Scheduled Tasks".

## v26.11.10 - Find settings fast, change them safely, and see why a status says what it says

*22 November 2026*

This release is mainly about Bridge, the newer console interface. It was tested in a browser against stand-ins and on the server, not against real endpoints.

**Finding things.** Ctrl K searches every setting by a word from its name or description, then opens the page and section and highlights it. Settings your mode or role does not offer are not listed. The side menu can stay open with labels and group names, and it remembers your choice. It now groups the daily pages under Operate, above the Configure groups. Pages that your deployment mode or role hides no longer appear in the menu; a styling fault had been drawing them anyway. Every data page shows how old its data is, and turns to a warning that points to Refresh at ten minutes or older. Links now carry the search, filters, sort and open dialog, so a copied link, a reload and Back all land on the same screen.

**Your own workspace follows you.** Pinned pages, recent pages, saved Endpoints views and snoozes are kept per administrator on the server, so they follow you between browsers. Pins you already had in a browser are carried over the first time. A Views menu saves the current search, filters and sort under a name, and a view can be pinned to the menu. Typing "failed windows 11 not seen 3 days" in the Endpoints search turns the words it understands into chips you can click to edit or remove.

**Changing settings safely.** All unsaved edits collect in one tray at the bottom of Bridge. Review lists each change by plain name with its old and new value (secrets are never printed), when it takes effect and how many endpoints will receive it. Save all sends one request with one authenticator check, and Discard puts everything back. A dot marks changed settings, Reset restores the shipped default, and a setting that needs another setting says so and offers to turn it on. A Show keys switch prints configuration keys under each setting. Before you save a change that weakens security, such as TLS, sign-in, agent HTTPS, signed requests and updates, certificate checks, password length or session length, you see what it exposes and what to do instead.

**History, best practice and undo.** Each settings page has a History button listing who changed which setting, when, and from what to what; history starts with the first save after this release, and a changed secret is listed without its value. Restore puts an earlier value back as an unsaved change. A Best practice button lists settings that differ from the recommended value for your deployment mode, with Adopt and Adopt all. Tagging endpoints, editing tags and disabling a policy offer Undo for ten seconds.

**Understanding what you see.** A Why? button on each control and on an endpoint's status shows the value the agent reported, when, and what clears it. Where the agent sent only a summary, it says so. A failing control, an out-of-date agent or a silent endpoint offers Fix it, a short walkthrough ending in Verify, which re-reads the endpoint. J and K step through endpoints in the current table order, and ticking two endpoints offers Compare. Needs attention groups can be snoozed for a day or a week. The Overview opens with a sentence and what changed since your last visit. Table helpers: Shift+click selects a stretch of rows, Ctrl+click copies a cell, C copies the row's name, and the Columns menu offers sets such as Compliance and Security. The header checkbox on the Endpoints table no longer scrolls away.

**Seeing and controlling what is in motion.** A Now strip at the top of every Bridge page shows staged agent rollouts, queued jobs, Conform runs awaiting results and anything held back. It can pause or resume the rollout. **Stop Conform** halts new dispatch: the server sends no policy and issues no execution tickets until you resume. It needs a reason and your authenticator and is audited. It does not undo anything or cancel running work, and endpoints keep enforcing the policies they already hold. Before an agent update or uninstall, the confirmation shows per endpoint who would change, who is held and why, who is current and who is skipped. It is a plan computed on the server, not a dry run on endpoints.

**Parity with the classic console.** Bridge now shows what v26.11.8 added to the classic console: compliance settings and the software list, vulnerability dashboards, the expiry radar, exclusion review dates, Active Directory reconcile, devices with no agent, the neighbour-reporting switch and framework evidence for the fleet PDF.

## v26.11.9 - A script library, and a deliberate window for writing new scripts

*7 November 2026*

This release was recorded before its signing pass, so it was not signed or released on its own, and it was untested on a real endpoint. Use the newest signed release.

Script.Run policies now run scripts from a **Script Library**: scripts reviewed once, pinned by hash and given a typed parameter form (text with a pattern, number with bounds, yes/no, choice). Creating a new script, whether adding to the library or signing a pasted one, needs the **authoring window**. The window is off by default, opens for 1 to 8 hours after re-authentication and closes itself. Adding, revoking and opening are always behind re-authentication.

Parameter values cannot become code. Curly quotes, control characters and line breaks are refused, and the assembled script is rebuilt and compared byte for byte when submitted. The local signer and the command-line signer hold their own setting for allowing new scripts, off by default, so someone who controls only Core cannot widen it. They also check that a library policy matches its own library entry. Both policy wizards gained a script source choice, a parameter form, a save-to-library panel, the window control and a manage-and-revoke list.

A refused request now reports "step-up is required" instead of a dropped connection.

**Bridge shows everything the console does.** Bridge had hidden parts of the console without replacing them. The Compliance page showed only the matrix, which left every compliance setting unreachable, including Report neighbouring devices and the compliance software list editor. Vulnerabilities had only the By CVE table, with no By endpoint view, graphs, custom dashboards, refresh or filters. Needs attention lacked the expiry radar and exclusion review dates, Endpoints lacked the Active Directory and devices-with-no-agent panels, and Reports lacked the framework evidence option. These are now all available in Bridge, and neighbour reporting also has its own switch and Save on the Endpoints page.

## v26.11.8 - Script risk review, expiry radar, observe-only policies and finding devices with no agent

*7 November 2026*

This release was recorded before its signing pass, so it was not signed or released on its own, and it was untested on a real endpoint unless stated. Use the newest signed release. The later sections record changes from v26.11.2 and earlier that had not been written down.

**Script risk review.** A Script.Run policy is now analysed before it can be signed. Core shows a 0 to 100 risk score, a band, every finding and a recommended fix, across about 130 checks covering secrets, identities, server names, personal and financial data, obfuscation, downloads, tampering with security controls or logging, credential theft, persistence, account changes, destructive commands, lateral movement, unpinned installs and scripts that would hang or misreport as SYSTEM. The administrator must accept the score for that exact script before the signer is contacted. The method and the points each check contributed are shown wherever the score appears, and the breakdown is signed into the policy. Some behaviour is never permitted and cannot be accepted: credential dumping, clearing logs, disabling endpoint protection, wiping disks or backups, running downloaded or decoded code, process injection, reverse shells, embedded private keys and card numbers, and tampering with EndpointOps itself. The signer recomputes the score from the script and refuses a mismatch or a prohibited script. The server rejects a Script.Run policy without a matching assessment. Policies signed earlier show "Risk not assessed". Both policy wizards gained a risk-review step. **A signer built before this change refuses Script.Run policies until it is rebuilt.**

**Windows install package.** The enrolment zip now holds `Install_EndpointOps_CLI.cmd`, `Install_EndpointOps_GUI.exe` and `README.txt`, with everything else in a `dependencies` folder beside them. The README prints the server URL and enrolment token. Linux and macOS packages are unchanged. The installer window previously copied only part of the package, so endpoints installed through it got no `agent-config.json` (no package trust settings, pinned server certificate or check-in interval) and no Tray Companion. It now copies the whole folder and pre-fills the server URL, token and self-signed option from the config file, and still asks if that file is missing. It follows the Windows light or dark setting. The installer was rebuilt but not yet signed.

**Enrolment tokens can be deleted.** Expired, revoked or used-up tokens have a Delete button, and Deploy offers "Clear N expired or used". A token that can still enrol must be revoked first, and deleting needs the same authenticator confirmation as revoking. Endpoints already enrolled are unaffected.

**Expiry radar** (Command Center, Needs Attention). One list, soonest first, of the Core TLS certificate, the policy-signing and agent-update signing certificates, the Windows code-signing certificate, every Conform policy expiry, the Conform licence, exclusion review dates and end-of-life dates for operating systems and some products on your endpoints. Items expired or due within 7 days, or within 30, also appear in the triage queue. A source the radar cannot read shows as a warning rather than being left out. End-of-life answers come from a table shipped with the release, with no network call. Each is supported, end-of-life or unknown, and unknown is never shown as supported. macOS is always unknown because Apple publishes no dates. The radar warns when the table is over 180 days old. Only administrators see certificates, policies, the licence and exclusions in the radar. An info item lists endpoints with no TPM or one older than 2.0; nothing about how endpoints authenticate has changed. Update exclusion entries for Windows, Linux and macOS can carry a review date, reason and owner; this does not change which packages are excluded, and exclusions with no review date are counted. The Enterprise `Exclusions.csv` is not covered.

**Observe-only Conform policies.** A policy can ask an endpoint to report what it would change and change nothing. The mode is signed into the policy, so Core cannot switch it, and enforcing later means signing a new version. A broker built before this release refuses an observe-only policy rather than applying it. Package.Ensure, Service.Ensure and BitLocker.Ensure support it; Script.Run and Firmware.Update refuse it. Results show as "Observed: would change" or "Observed: already conforms" and are never counted as converged.

**Three new capabilities.** Setting.Ensure (a named Windows setting from a fixed list: screen lock timeout, SMBv1 off, RDP needs NLA, AutoRun off, UAC on, WDigest caching off, PowerShell script block logging), Firewall.Ensure (one profile on or off) and LocalAdmin.Audit (reports local administrators not on your list and never removes anyone) are Windows only. **A licence issued earlier does not grant them. Re-issue the licence and restart a running Licensing Authority before they run.** The policy wizard gained a Mode control and typed values.

**Framework evidence and devices with no agent.** A checkbox on Reports appends pages to the fleet PDF mapping what EndpointOps measures to ASD Essential Eight, CIS Controls v8 IG1 or POPIA section 19. Each control is Evidenced, Partly evidenced, Gaps found or Not evidenced by EndpointOps, with counts; controls the tool cannot see are listed. It is configuration evidence and never says an organisation complies. Security Auditor or administrator only. In Enterprise, Active Directory reconciliation runs a read-only LDAP query with your existing bind settings and lists computers in AD with no agent and agents with no AD object. Disabled objects and chosen OUs can be ignored, each ignored OU needs a reason and an expiry, and it is off by default. In Standard, neighbour discovery is off by default. When turned on with `NeighbourDiscovery.Enabled`, each agent reports the addresses in its own ARP table without probing or scanning, and Core lists devices that no enrolled endpoint owns. A label needs a review date, and turning the feature off deletes what was stored. Quarantined endpoints are not told to collect. Neither has run against real infrastructure.

**Fixes.** A refused dashboard widget save now says so instead of silently showing the previous layout.

**Recorded late: v26.11.2 and older.**

*Agents poll more often and act on what they find.* An agent now acts when the server signals a policy change or pending job, running as an ordinary check-in, instead of waiting up to an hour. The server sets the policy-check, check-in and telemetry intervals with a 30 second floor (Windows uses 60 seconds), and the server's value wins over the installer's local one. The Windows Standard agent can restart the machine after the postpone limit is reached (`UserPrompt.RestartAfterMaxSkips`, off by default), with a 15 minute countdown (5 to 60), skipped in business hours and only when a restart is pending. Enterprise `AutoReboot` stays report-only. Windows and Linux tray companions show one notice when a restart is pending and remind after 4 hours; the server now forwards `TrayCompanion.ShowRebootWarning`, which it never did before. macOS is unchanged. The Standard Windows prompt now honours `AllowStandardUsersToRequestUpdate`, `MinimumMinutesBetweenManualRuns` and a user's Postpone, and the postpone budget resets after a clean pass. Visual Studio Build Tools can be updated from a LAN layout served by the cache node (off by default), configured on the Update Proxy / Cache tab, built with `Tools/New-EndpointOpsVsLayout.ps1`. It has not run against a real Visual Studio.

*Enterprise mode gets the Standard agents' trust and inventory features.* The Windows Enterprise agent has the installed-file integrity self-check and Authenticode thumbprint pin, both off by default, read from the machine-local `local-security-policy.json`. The Linux Enterprise agent has the integrity self-check against a pinned key. Enterprise agents report endpoint protection, compliance products, hardware, service checks and `MachineGuid`, shown as "Machine ID" in the endpoint drawer; Linux Enterprise gained service checks and software inventory, both off by default. `EppInventory.Enabled` switches endpoint protection collection off (on by default, Enterprise only). Windows Enterprise can self-update from an operator-managed share (`EnterpriseAgentUpdate`, off by default). It needs the key id and certificate pinned on the endpoint, verifies the signed manifest and file hash, accepts only a newer version, checks Authenticode, replaces the script with rollback, and refuses every update on an endpoint with no pins. Linux Enterprise self-updates from `AgentUpdate.SourceDir`. `Install-EndpointOpsTrustPins.ps1` (Windows) and `Linux/endpointops-trust-pins.py` provision pins with Bundle, Apply, Revoke and Verify. Pins come only from the operator. The release signing pass now also signs manifests for the Windows and Linux Enterprise agents. The Linux integrity check reports `NotDeployed` on a build that has not been through signing.

*Fixes.* The Linux agents treated a service that does not exist as running, which would have read every absent compliance product as installed. They now check whether the service exists. A strict-mode error on empty objects is gone. The dashboard's service-check failure count never rose and the "Service check failure" risk reason never fired; both now work. Agent authentication is faster (69 ms to 19 ms per request at 5,000 endpoints). Core requests Conform tickets 100 identities at a time, which brought 5,000 identities from 47 seconds to 50 calls with the slowest at 2.5 seconds. A single policy beyond about 25,000 endpoints could still time out. Sending `SIGUSR1` to the server writes every thread's stack to `hang-dump.log`, so a hang can be captured. From a menu audit: the Linux Servers tab and `UserPrompt.BestEffortRescheduleTask` are Enterprise-only, missing template keys were added, `StaleAfterHours` is read, the three `AgentTags` switches work and Enterprise hardware columns show when the data exists. `Branding.ConfiguratorLogoEnabled` is honoured by the Branding preview. The troubleshooting guide's tarball rollback now uses `tar -C /opt`; the earlier `-C /` form scatters the tree into `/` and leaves the app untouched.

*Older changes never recorded.* From v26.10.21, after 3 runs in a row that fail to reach the server, every agent probes `PreviousServerUrl` with the same trust check a migration must pass and switches only if it passes. There is no https to http downgrade, and a successful check-in resets the count. From v26.10.14, a failed Conform Package.Ensure now says whether the package manager was offline, the id was wrong or the installer failed, and notes that the LAN cache for the update run does not cover Conform. Known limit of v26.10.20: an endpoint with `RequireSignedAgentUpdates=false` accepts that update and then cannot find its config at the new path. It cannot be repaired remotely; reinstall it.

## v26.11.7 - Agents no longer take commands or signing trust from the server

*6 November 2026*

The agents no longer accept anything from the server that could change what code they run as a privileged user. Before, the Linux Standard agent ran a reboot command taken from Core's config as root, and any administrator session could set it, including a stolen one, with no extra confirmation. The Windows Standard agent also copied its update-signing trust from every check-in, so whoever controlled the server could choose the key and Authenticode signer for code the endpoints then ran as SYSTEM. An empty signer pin let any publicly trusted publisher through.

Now the Linux agent ignores a reboot command sent by the server and runs its own `shutdown -r +1`. A different command can be set only in the endpoint's own `agent-config.json`, and only while that file is owned by root and not writable by others. Package lists for Linux updates accept package names only. The Windows agent keeps its own local trust pins and logs any difference the server reports. An empty Authenticode signer list now refuses agent updates, broker updates and the tray, prompt and request-processor downloads. The installer writes the pin from the bundled `EndpointOpsCodeSigning.cer`. The VC++ redistributable and the WinGet prerequisites must be signed by Microsoft before they are installed. The request-processor task always runs with `AllSigned`, and a tray task or path sent by the server outside the EndpointOps tray folder is replaced by the default.

Saving settings that change what endpoints execute (the Linux, macOS and Windows app-update sections, tray task and script fields, agent and broker artifact paths, direct-job rate limits and the proxy list) now needs a fresh step-up confirmation. Each such save is written to the audit log as "Fleet-execution config changed", naming the fields.

**What you must do**
- Changing the update-signing key or the Authenticode certificate no longer reaches enrolled Windows endpoints from Core. Add the new key ID and certificate, or the new thumbprint, to `agent-config.json` on each endpoint as an administrator before releases are signed with it. Re-running the installer adds the thumbprint of the certificate it carries but keeps the endpoint's existing update-signing keys.
- A Windows agent whose script is not validly signed (a development copy) refuses self-update, broker updates and tray downloads until it is reinstalled from a signed release.
- A reboot command set in Core is ignored. An endpoint that needs a different one must have it in its local config.
- Scripts that save settings through the API must send a `config-fleet-execution-change` step-up token when they change any of the fields above.

### The Let's Encrypt renewal no longer runs as root

Two jobs on the server that ran as root followed links the web-app account could plant, which could let that account gain root. These were the Let's Encrypt renewal timer and the bind-address step that runs before the web app starts. The renewal now runs as the `endpointops` service account with only the right to bind a low port, and the "Renew certificate now" action in the privileged helper uses the same path. Certificate validation files are written safely, so a planted link is replaced and its target is never written. The bind-address step refuses a symlinked config. The Let's Encrypt directory URL, and every URL the certificate authority returns, must be `https://`.

Because the first update to this version runs the old updater, which does not reinstall the renewal unit, Let's Encrypt renewal refuses to run until the next update and the journal names the fix. To fix it immediately, run as root:

`install -m 0644 /opt/endpointops-app/Server/endpointops-acme-renew.service /etc/systemd/system/`, then `chown -R --no-dereference endpointops:endpointops /var/lib/endpointops-app/tls`, then `systemctl daemon-reload`.

These now stop working, each with a message naming the fix: a Let's Encrypt certificate folder `endpointops` cannot write, a non-https directory URL, a config that is a symlink, and a managed self-signed certificate located outside the config directory. In that last case the certificate is not regenerated and the web app still starts.

### Root approvals are tied to what they approve

A root approval for an agent update trust change or a fleet job named only an ID, which the web app knows. A compromised web app could have attached its own signing key or job batch to an ID an administrator had approved for something else. Approvals for these two operations now carry a hash of the exact content, and the root broker recomputes it before writing. When the install has two or more administrators, the person who requested the change cannot approve it.

A request with no approval now waits for up to an hour instead of failing, and the console names the next step: run `sudo python3 /opt/endpointops-app/Server/Create-RootApproval.py --request-file <RequestFile> --approved-by <name>`. The tool shows the key IDs, certificate fingerprints or every job and target, and writes the approval only after you type `APPROVE`. Approvals written before this release for these two operations, and requests queued before the upgrade, are refused. Create them again with `--request-file`. Other operations, such as restore and certificate renewal, are unchanged.

### Hidden authenticator prompt and clearer vulnerability status

In the Bridge console, an action started from inside a dialog (Update to latest, the toolkit ZIP update, OS and dependency updates, cache-node actions) showed "Waiting for your confirmation..." with nothing to confirm, because the authenticator-code and typed-confirmation prompt opened behind the dialog. The prompt now appears above it. The classic console was not affected.

The vulnerability scanning status now groups open cases by reason and product and gives a one-sentence headline, so "no endpoint has reported installed software" is not read as "no vulnerabilities". When a product's open cases are mostly records that name it with no version, the status flags the likely cause, a product name that does not match the installed software, and points to checking the app's CPE vendor and product on the curated list.

## v26.11.6 - Vulnerabilities are compared locally, and what cannot be compared becomes a case

*5 November 2026*

A fully patched endpoint was reported as a critical vulnerability. The server had asked the National Vulnerability Database (NVD) for a verdict per installed version and trusted it. For one security product, NVD mixes ranges in product versions with ranges in build numbers of components, so an installed version of 20.0.7.0 compared as below a fix that was really a component build. The comparison now happens on your server, and a build number is never compared with a product version or offered as the version to update to.

EndpointOps now keeps an inventory of the Windows software on your estate as distinct products and versions, and a per-product cache of NVD's affected ranges, refreshed daily and once at the start of a scan when due. Only products found on your endpoints are fetched. If a sync fails, the cached data is kept and the product is not marked synced.

Each product now gets one of three results: affected, not affected, or unresolved with a reason. An unresolved result becomes a case that waits with its reason. It is never counted as vulnerable and never as clean. The scanning status shows coverage (products seen, identified, assessed, not assessed) and open cases.

The matcher is chosen by `VulnerabilityScanning.ThirdPartyWindowsApps.Engine`. The default, `auto`, matches a product locally once its cache has synced and keeps using the NVD query for products whose cache has not, so nothing is skipped while the cache fills. `local` never falls back, and `legacy` keeps the previous behaviour. A page for working through cases, and the same approach for Conform enforcement and other areas, is not part of this release yet.

## v26.11.5 - Conform policies verify on endpoints again

*5 November 2026*

Every Conform policy failed on the endpoint with "execution ticket signature did not verify against the compiled-in Licensing Authority ticket key". The broker, the component that runs Conform actions on the endpoint, trusted a ticket key generated in a development checkout, not the key the Licensing Authority host actually signs with, so no ticket the host issued could verify. The broker now trusts the host's key. Endpoints keep refusing tickets until they receive this broker, so update your agents to this release.

## v26.11.4 - Every problem the console reports comes with a guided fix

*5 November 2026*

The Bridge console no longer reports a problem and leaves you there. Each warning, empty state and gap says what is wrong in plain language and offers a guided path to fix it, ending in a step that re-reads the real state. There are 14 guides, covering the recovery-key escrow, backups, no endpoints, no signed policies, silent endpoints, older agents, the Agent API being off, a paused rollout, step-up MFA being off, exclusions, compliance rules and unlicensed capabilities. Steps tick themselves when the console can see they are done. A guide hands you the documented step and only reads to verify. It never collects a key or passphrase in the page.

**Clearer statuses.** Recovery keys now says "Recovery-key escrow is not ready" with a "Set up escrow" guide, and the server's raw reason stays under Technical detail. A backup the service account cannot read shows as "Can't verify" in amber with a guide, not as a pass. With no endpoints enrolled, the Overview shows "No endpoints yet" and an enrol action, instead of a passing 0, an empty chart or "every endpoint is reporting and conformant".

**Smaller changes.** "Where enforcement is not reaching" names the action on each row. Getting started shows progress and makes the next step a button. The enforcement chart says it covers 14 days beside the 7-day totals. The Overview activity feed shows one line per event, merges a password step with its sign-in, and flags a failed follow-up step inside an event that reported success. The sidebar flyout is wider so long labels fit on one line, selected, hover and keyboard focus look different, and eight icons shared by two pages are now distinct.

**Fixed.** Value rows such as This server and Fleet status broke words mid-token and drew chip text as large uppercase labels, which made the Backup cell hundreds of pixels tall. Run health checks only refreshed endpoints and now runs the health checks. A new fleet could not approve its first machine, because the "No endpoints enrolled yet" card replaced the Managed, Quarantined and Retired tabs, which made quarantined machines unreachable. The empty message now shows only when all three lists are empty.

## v26.11.3 - The toolkit updater no longer fails on a live log

*5 November 2026*

Updating the toolkit on the server failed at the log-directory backup with "file changed as we read it". The web app is still writing its log while the updater archives it. The updater now treats that as a warning and continues, and still stops on any other backup failure. The backup of the app folder is unchanged.

## v26.11.2 - The Bridge console, four console fixes, and accessibility

*5 November 2026*

**Bridge is the new console layout, and the default.** An icon rail replaces the sidebar. One top bar carries the breadcrumb, search and display settings, a status bar shows the mode and fleet counts, and every detail, form, confirmation and result opens in a dialog instead of a side panel or a new page. It is a skin chosen under Appearance: a browser with no stored choice gets Bridge, an explicit Default or Dead Reckoning choice is kept, and the sign-in page is unchanged.

Every page in the rail works against the real API with every action its classic page has: Overview, Needs attention, Inventory (with retired and quarantined lists, bulk actions and the endpoint dialog), Compliance, Vulnerabilities, Audit and activity, Agent logs, Tags, Reports, Deploy, Policies, Conform capabilities, Licensing, Update options, WinGet, Exclusions, Removals, Recovery keys, Security, Update cache and System maintenance. Settings forms keep their real controls, restyled, and the long guides get an index. Every change made in Bridge goes through the console's own protections, including the CSRF check, step-up prompt and typed confirmation, so a Bridge action is as protected as its classic counterpart.

**Scale and accessibility.** Tables that can grow load a page at a time (50 to 500 rows), and at 5000 endpoints rendering, sorting, filtering and select-all take under 100 ms. Everything can be used from the keyboard, with a skip link, visible focus rings, and dialogs that trap and restore focus. Landmarks, table semantics, live regions and names for icon-only controls are in place, and no status is shown by colour alone. Text and controls meet WCAG AA contrast in dark and light, base text is never smaller than 12 px, and Comfortable or Compact density with 100, 115 or 130 percent text is stored per browser and set from the top bar or Appearance. Reduced motion, high contrast and forced colours are honoured.

**Four classic console defects fixed.** The Inventory column chooser could never switch on a column that is off by default, and now can. The Conform wizard required optional fields such as the installer pin and protector GUID, so some policies could not be authored. Optional fields are now skipped when blank. Editing a local account's roles replaced its whole record and cleared its MFA enrolment, and an edit now keeps it. Revoking a user's sessions reported success after a cancel or failure, and now reports what happened.

**Eight server and console defects fixed.**
- On a large fleet, the endpoint status list kept only the 500 newest endpoints, dropping stale or failing ones. It now keeps every endpoint that needs attention first, and the console says "Showing N of Total".
- The data-flow and architecture diagrams on the System page returned an error.
- Removing a tag could skip the step-up prompt when done through a full replacement, which is what the classic Save tags sends. Every tag removal now needs step-up and the console prompts for it.
- The tag-change audit event listed no endpoint, and now does.
- The audit log was filled with web access lines and one "Troubleshooter wizard run" per console refresh, pushing real administrator events out of the newest 500. Access lines are no longer audited, and automatic runs are audited only when they probe live.
- The console fired the automatic troubleshooter run before its CSRF token arrived, causing an intermittent 403.
- Agent-log "Report received" messages carried the whole compliance list, and records showed the server's file path to read-only roles. The message is now a short summary and the path is shown only to administrators.
- "Config saved" and "Admin revoked user sessions" audit events now name the sections changed and the user.

## v26.11.1 - A cache node that does not run as root, installer lookup for Conform, and a pass over the console

*3 November 2026*

**The proxy/cache node no longer runs as root.** The installer creates an `endpointops-cache` account and moves ownership of the config, cache and log directories to it before switching the service. If the migration or the service start fails, the node stays on root with a warning rather than going down. The uninstaller also removes the policy-check and telemetry scheduled tasks.

**Conform installs can be pinned from a lookup.** In the `Package.Ensure` wizard step, a "Look up installer" button offers installer URL and SHA-256 pairs for you to review and sign. Nothing is stored, and Core still never names an installer and its hash as a trust source, so you remain the one who approves them. The button says so if the lookup is unavailable.

**Security.** The setting that let a standard user start the SYSTEM request-processor task was removed. The cost is waiting for the 15-minute interval. The sign-in page now allows only its own scripts rather than any inline script, and falls back to the old policy with a warning if that fails. The signer's signature-block removal no longer adds or removes a byte-order mark or changes line endings.

**Console fixes.** Static tag picker selections now survive filtering and refresh. A rejected step-up code caused an unhandled error in about 35 places, and now shows the server's message. Removing a service check through "Save this page" now asks for step-up. The sign-in code field's pattern was invalid in current Chrome and silently skipped validation. The path browser closes on Escape and returns focus. The six sign-in page step icons were invisible on the Dead Reckoning skin and now show.

**Behaviour changes.** Reading a migrated managed data store now raises an error if the datastore fails, instead of returning an empty default that a caller could write back over real data. The health data no longer includes a top-failing-packages item, which never held anything. 29 further code review findings were fixed and 9 closed.

## v26.10.28 - Update Options per tag, real Linux and macOS patch options, and Conform on by default

*27 October 2026*

**Windows Update Options can be scoped per tag or group.** An optional `UpdateOptionsRules` list lets a tag or group have its own Update Options instead of every endpoint sharing one, for example scan-only for a `Servers` tag while everything else installs. Each endpoint gets exactly one matching rule, using the same agent, tag, group and `*` scoping that Conform policies use. An endpoint that cannot reach the server keeps working with its local config. The Configurator's Update Options tab has a rules editor, and the configuration check warns about an empty or unrecognised scope or two rules that could both match one endpoint. Existing configs keep working unchanged.

**macOS gets real patch options.** `MacOSAppUpdates` (Homebrew, through the Standard macOS agent) gains `Mode` (UpdateAll or TargetedPackages) and `TargetPackages`. This also fixes a bug: Exclusions only trimmed the reported list of pending updates, while the real `brew upgrade` still upgraded excluded packages. The upgrade now receives an explicit list, so Exclusions and TargetPackages are enforced on the real command. There is no automatic reboot option, because Homebrew updates do not need one.

**The Linux Standard agent catches up with Enterprise.** `LinuxAppUpdates` gains `Mode` (UpdateAll, TargetedPackages, SecurityOnly, KernelOnly), `TargetPackages`, kernel update controls (`AllowKernelUpdates`, `KernelPackages`) and `AutoReboot` with real reboot-required detection. The same Exclusions bug is fixed the same way. Compliance-only mode and distribution major-version upgrades are not offered. Kernel and exclusion blocking applies to each EndpointOps run only, so it does not stop a manual `apt upgrade` run outside EndpointOps.

**Three schedules for Standard agents.** Each Standard agent now runs in three modes on its own schedule: a check-in (jobs, Conform reconcile and the full report, every 60 minutes by default), a policy check (a cheap read-only "has anything changed" call, every 10 minutes) and telemetry (the heavy data upload, every 1440 minutes). On Windows these are three scheduled tasks, on Linux three systemd timers, and macOS has the same three modes. Intervals come from the endpoint's own config (`CheckInIntervalMinutes`, `PolicyCheckIntervalMinutes`, `TelemetryIntervalMinutes`). In this release the policy check only observes and logs, so jobs and Conform reconcile still wait for the next check-in. The original notes for this release did not mention this change.

**Conform is on by default.** The server-wide `Conform.Enabled` setting used to default to off, so every fresh install needed a Raw Config JSON edit before Conform could do anything, even after licensing was connected and a policy signed. It now defaults to on, and the shipped config template and example configs say so. This grants no trust by itself: a fresh install has no trusted policy-signing key or stored policy, and trust, per-policy enable and disable, and the Licensing Authority's continuous entitlement check still decide what runs. The setting remains a manual kill switch in Raw Config JSON for pausing Conform fleet-wide. To pause one policy, use the step-up-protected Enabled control under Conform Desired State.

## v26.10.27 - Enterprise-only settings are hidden in Standard mode, and saves now confirm with a toast

*26 October 2026*

**Saves confirm on screen.** After an administrator reported that creating and deleting a tag showed no confirmation, every save, apply, delete, queue and reveal action now also shows a toast, not only the inline status line. The largest gap was the generic "Save this page" button on every Configurator tab, which never showed one. Others covered: static tag apply, remove and delete; local user create, password reset and delete; endpoint reactivate, approve and inline tag edit; agent-version update queue; backup download and restore; branding logo upload; dependency and OS or kernel update queues; enrolment token creation; deployment package download; saved-report actions; BitLocker key reveal; and the local-file Exclusions, Uninstall, Required Files and Compliance saves. Deleting a local user previously gave no confirmation at all. Enrolment token creation and BitLocker key reveal show only a short title in the toast, never the secret, which stays in the persistent inline status so it can be copied.

**Enterprise-only settings no longer reachable from Standard mode.** The Core Settings, Toolkit File Names, Exclusions, Removals and Required Files tabs edit paths and files that only the Enterprise-mode agents read. The Standard agent gets exclusions, uninstalls and required files from the API. Those five tabs are now hidden in Standard mode. Hiding the tab alone would have been cosmetic, because a direct call to the config API could still read and write that data, so the API now leaves those keys out of Standard-mode responses and quietly restores the stored value if a Standard-mode save tries to change them. Nothing is deleted, so switching back to Enterprise later brings the old settings back untouched, and a Blocked security audit event names the fields that were reverted.

**Search fields.** Every "Filter by..." field was drawn as an unstyled browser default next to its neighbours. They now match, with a hover state.

## v26.10.26 - Eight more destructive actions now require step-up MFA

*25 October 2026*

A second pass, after live testing showed that "Delete tag" still skipped the MFA prompt, found that the earlier audit had left out several red buttons as lower severity. The rule is that every red button requires step-up, so this release closes the rest: deleting or removing a static tag (both "delete everywhere" and "remove from selection", in Tag Management and Endpoint Inventory), deleting a saved dashboard, revoking an enrolment token, deleting a single cached file, and removing a mirror domain.

Tag removal sends one request per endpoint, so a bulk removal now shares a single approval instead of asking for a fresh MFA code for each endpoint.

## v26.10.25 - Seven destructive actions now require step-up MFA

*25 October 2026*

An audit of every delete, remove, retire, revoke and disable control found seven that reached the server with no step-up confirmation: deleting a Conform policy, deleting a local admin user, resetting another user's password, resetting another user's MFA enrolment, revoking one user's or all users' sessions, and halting a staged agent rollout. All seven now ask for step-up in the console and on the server.

Resetting another user's MFA and halting a rollout always require step-up, whatever the setting: resetting someone's MFA disables their second factor, and halting a rollout is the one staged-rollout action that cannot be undone. The other five follow the standard opt-in step-up setting. Every "are you sure" prompt still opens the app's own dialog, never a native browser popup.

## v26.10.24 - The sign-in page shows the six-step loop

*25 October 2026*

The six cards on the sign-in page read as unrelated feature blurbs, though EndpointOps works as a loop that repeats. They are now labelled Define, Observe, Detect, Conform, Verify and Repeat, numbered, and linked so it is visible that step 6 returns to step 1. There is no functional change. The version was bumped only to produce a deployable tag, because the toolkit updater pulls by signed git tag.

## v26.10.23 - Twelve admin-security settings removed, and panels you can rearrange

*25 October 2026*

**Security settings that no longer exist.** A review of every setting in the Configurator asked whether an administrator should ever be able to turn it off. Twelve settings that controlled EndpointOps' own security posture, not fleet policy, were removed and their safe behaviour is now fixed. Sign-in can no longer be disabled once a real login exists: creating a local user turns it on automatically, and that is the only path that does. Step-up MFA is always required for destructive actions whenever sign-in is on. The session cookie's Secure flag always follows the actual connection. The HTTPS, signed-queue-request and update-cache TLS validation checks can no longer be overridden. Two of the twelve (`AgentUpdate.RequireSignedAgentUpdates` and `RequireInstalledArtifactSignature`) were already inactive and silently dropped on save for over a release, because they go through the root-approved trust-file flow instead. mTLS client certificates and the privileged-broker root-approval gate remain settable options.

**Rearrange and resize panels.** On most pages, the bordered, headed panels (not the small KPI tiles) can be dragged into a new order and resized to span 1, 2 or 3 columns, as the Dashboard Graphs grid already allowed. Changes save automatically per signed-in account and persist across sessions until you change them again or click "Reset layout." The Graphs and Vulnerabilities dashboard grid and the Conform Desired-State Policies studio keep their own layouts.

## v26.10.22 - New endpoints wait for approval before they are managed

*24 October 2026*

**Action on upgrade:** every newly enrolled endpoint now lands Quarantined, meaning checked in but unmanaged, until an administrator approves it from the new "Quarantined endpoints" panel in Endpoint Inventory. Endpoints that are already enrolled are unaffected.

A quarantined endpoint receives no Conform policy, no software, compliance or update work, and takes no Licensing Authority seat. Approving it with one click releases it into management, and no step-up is needed.

**Removing tags.** Endpoint Inventory has a "Remove tag" button next to "Apply tag" that strips a named tag from every selected endpoint. Under Tag Management, Static tags, "Remove tag from selected" acts on the picker's selection, and "Delete tag everywhere" finds every endpoint carrying the tag and removes it from all of them in one pass, after a confirmation. An over-length legacy tag, from before the 15-character limit, can still be removed.

**Also.** The per-row description column was removed from the config pages, because it showed the same fallback text whatever the field was. A floating "Back to top" button appears on any page once you scroll past 400 px. Pausing fleet or staged rollouts and disabling a Conform policy already required step-up, and that remains the case.

## v26.10.21 - Conform can act on Windows endpoints, and tells you why when it does not

*21 October 2026*

**Upgrade.** Endpoints on v26.10.20 take this release by self-update. Endpoints still on v26.10.19 or older cannot self-update across the v26.10.20 rename and need the new installer (see v26.10.20). On its first run, every Windows endpoint checks its install folder and repairs it if needed. A repair is logged once as CRITICAL and means the folder had been writable by a standard user, so review its contents.

**Security: the Windows install folder is now locked down.** The folder `C:\ProgramData\EndpointOpsStandard` holds the agent's configuration, the Conform trust file and the broker (the component that carries out Conform's changes). The installer used to accept an existing folder as it found it, and Windows lets any user create a folder under ProgramData. Someone who could write to that folder could replace those files and gain SYSTEM access. The folder is now owned by Administrators and writable only by SYSTEM and Administrators. The installer secures it before writing anything and refuses to install into a folder it cannot secure, and the agent re-checks it on every run.

**Conform can now act.** No enrollment package had ever carried the server's policy-signing public key, so the broker refused every policy and Conform could not act on any Windows endpoint enrolled through the Core. Enrollment packages now include it, and the Windows, Linux and macOS installers and the setup EXE deploy it. Endpoints enrolled before this release need a fresh enrollment package, or the file `conform-policy-trust.json` placed by hand (HOW-TO-GUIDES.md, Conform step 7).

Linux and macOS agents now follow the server's Conform switch. They previously read it only from local configuration, so Conform never ran on them unless someone had edited the endpoint by hand.

**You can see why a policy is not acted on.** The endpoint drawer now shows **Waiting for check-in** or **Not served** with the reason: Conform off, no trusted key, expired, no expiry, not licensed, or backing off. A new **Readiness** panel on Conform Desired State > Capabilities and on Conform Licensing shows whether Conform is on, how many policy-signing keys the server trusts, the licence, and whether each stored policy can be served. Every agent also writes one Conform line to its log per run, including each policy held back and why.

**Hardware inventory is visible in the Core.** Hardware inventory was already collected and exported, but the Core showed none of it, and the Hardware line in the endpoint inspector read "not reported" for every endpoint. Conform Desired State > Compliance now has a **Hardware inventory collection** card covering every hardware field. Collection is still off by default, and the settings warn while serial numbers and asset tags are collected. The endpoint inspector has a new **Hardware** tab (system, firmware, processor, memory modules, disks with media type and health, TPM and battery), and fields a platform cannot provide read "n/a on macOS" or "n/a on Linux". Twelve optional hardware columns are available in the endpoint table, including BIOS version, TPM and worst-drive disk health, shown in red when not Healthy. They are hidden in Enterprise mode, where nothing collects hardware. The setting that lets Windows Update include firmware now has a settings field with warnings, where before it could only be set by editing the JSON.

**BitLocker recovery keys have a page.** Fleet Inventory > Recovery Keys lists escrowed keys with their disclosure history, flags any sealed to an older escrow key (those cannot be opened with the current one), and lists pending rotations with the exact arguments to sign and a copy button. **Reveal** asks for the escrow passphrase, then an authenticator code, and shows the key once. Closing the dialog removes it from the page. Security Auditor sees every record and the full disclosure history but has no Reveal button. A BitLocker recovery-key escrow card was added under Compliance, and settings now report an error when escrow is on without a public key file.

**Server upgrades keep working after the rename.** A server upgraded to v26.10.20 could keep configured paths into the removed Workgroup folder, so its enrollment packages shipped without the code-signing certificate or agent manifest, and a new endpoint enrolled from one would never run its agent. The server now applies the rename migration at startup. A configured file path that no longer exists falls back to the shipped file, and the stale setting is logged.

**Installs from the cache.**
- Exit codes 3010 and 1641 ("installed; a reboot finishes it") count as installed.
- Built-in installer types (MSI, Inno, Burn) write their own installer log, which is saved beside the agent log when an install fails. Before, a failure left no evidence.
- Pinned installs get an 1800 second timeout instead of 600.
- A cache-node refusal names the refused host and where to approve it (Software & Patches > Update Proxy / Cache > Rejected mirror requests), instead of only "mirror returned HTTP 403".
- Reinstalling the agent keeps the package-install and local Conform sections of its configuration.

## v26.10.20 - Workgroup and Domain become Standard and Enterprise, and cached installs now install

*20 October 2026*

**Read this before upgrading: no existing endpoint self-updates across this release.** The type of the signed update changed, so every agent on v26.10.19 or older refuses the new update with "Agent update manifest ArtifactType mismatch" and keeps running its current build. This is deliberate: the endpoint stays enrolled and keeps checking in, but does not upgrade. Run the new installer on each endpoint (Windows, Linux, macOS) to bring it across. The installer moves the endpoint's identity (configuration, key directory, state and install folder) to the new paths and removes the old scheduled task, systemd unit or LaunchDaemon. The identity is carried over rather than recreated, because a retired identity cannot re-enrol. Until an endpoint is reinstalled, none of the agent fixes in this release reach it.

**Workgroup is now Standard, and Domain is now Enterprise** wherever they name the deployment mode: text, installed paths, task and service names, and the WorkgroupAdmin role. DNS and ACME domains, the mirror allowed-domains list and Active Directory wording are unchanged. Nothing accepts the old names, so a configuration that still says `"Mode": "Workgroup"` or `"Domain"` fails validation until you change it. On the server, a migration rewrites a deployed configuration, moves the data folder and renames local users' WorkgroupAdmin role. The toolkit updater runs it before the configuration is read.

**Cached installs now install.** Windows agents fetched installers through the LAN cache, verified them, and then handed them to WinGet in a way WinGet rejects unless an administrator-only feature is on. It is off by default, so every cached install failed, in every release since the cache shipped. It looked successful only because WinGet failures were reported as success until v26.10.19. The same fault affected the Conform broker's pinned package installs. The verified file is now run directly. MSI files go through `msiexec`, and Inno, Burn and Nullsoft installers get explicit silent arguments. EXE installers are refused rather than guessed at, because a bare EXE has no silent switch that works across vendors and one started without it would wait for an answer on a desktop nobody can see. Supply the switches per package with `PackageInstall.SilentArguments` in the agent configuration, or in a Conform policy with the signed `InstallerSilentArgs` field. During the agent's own update run, a refused package still falls back to `winget upgrade` when policy allows direct fallback. Failed installs are no longer logged as "not cached via the proxy/cache route", which pointed diagnosis at the mirror for a failure unrelated to it.

**Recovery paths that did not work now do.** In ProductionMode, v26.10.18 refuses to start when the agent-update trust file is damaged, but the only repair was a console action on the service that would not start. The privileged helper now has a `repair-agent-update-trust` command (with `--dry-run`) that rebuilds the file offline. It writes atomically, keeps the owner and mode, saves a `.pre-repair` copy and refuses a file that is not root-owned. The certificate survives intact and can be recovered, and the earlier message saying otherwise has been removed. `endpointops-toolkit-update.sh --git-ref` could not roll back without the web service, which is the only time it is needed. It now reads the same root-owned files the helper reads, when the helper has not supplied the values.

**Endpoints.** An endpoint that cannot reach the server used to look the same as one switched off. Each agent now keeps the failure, sends it on the first check-in that gets through and deletes it only once the server acknowledges it, and the endpoint drawer shows it. Linux and macOS agents now check a new server URL before switching to it, as Windows already did. Before, one wrong server URL could leave every Linux and macOS endpoint unable to reach the server and unable to be told the right address.

**Core.** The sidebar's Server build now shows the running build rather than an editable setting. After one edit it had shown 26.10.17 while 26.10.19 was running.

## v26.10.19 - The Core no longer freezes, and enrolment works behind a reverse proxy

*19 October 2026*

**Upgrade if the Core has ever stopped responding.** The Core froze three times on 18 and 19 October: once after nine hours and twice more within the hour. From outside, nothing looked wrong. The service reported running at almost no CPU, the port was open and memory and disk were fine, yet every request timed out, including from the server itself. The cause was a deadlock between two threads opening and closing database connections at the same moment. The database module now allows only one thread through that step at a time. The cost is negligible, because each database access is a short open, read and close.

The trigger was a page the console polls, which opened two connections per read to re-check a migration that can only change once. That check now runs once and is repeated only after a restart.

**Enrolment behind a reverse proxy works again.** v26.10.18 added a check that refuses to create an enrolment package when the TLS mode claims a publicly trusted certificate but the certificate file on disk is self-signed. That is right for a Core that agents connect to directly. Behind a reverse proxy it is the wrong question: with agents reaching a proxy that presents a publicly trusted certificate, the local self-signed certificate covers a hop agents never validate, and a package without a pin is correct. One deployment of this kind, with agents connecting through Cloudflare to nginx and on to the Core, had enrolment blocked entirely.

The check now asks whether agents actually see that certificate. A new `WebServer.TlsTerminatedByProxy` setting says so explicitly. It is also inferred when `TrustProxyHeaders` is on and `TrustedProxySubnets` is not empty, since the server already requires both before it believes forwarded headers. An unreadable certificate or a missing pin is still refused. The refusal message now lists all three ways to resolve it.

## v26.10.18 - Conform can run on Standard endpoints, and agents no longer use gigabytes of memory on downloads

*18 October 2026*

**Upgrade to use Conform on Windows.** Conform had never run on any Windows Standard endpoint, in any release. You could author a Package.Ensure policy, target it, and nothing happened, with no error to explain why. There were two causes. The agent read the on/off setting only from a local file that no enrollment package or check-in ever wrote, so nothing short of editing a SYSTEM-owned file on each endpoint could switch Conform on. Conform's setting now arrives in every response the agent receives from the server and follows the same rule as other policy settings: the server's value wins, with local configuration as the fallback. The broker's file location and trust file location deliberately stay local, because a server that could name the program an endpoint runs would be a far larger grant than a feature switch. Second, the enrollment package bundled the broker program but neither installer copied it out. Both now deploy it, with the Conform trust file when the package carries one.

**Agent memory use.** Both agents used about seven times a download's size in memory while fetching mirrored installers, measured at 3.4 GB and 3.9 GB on a single endpoint. They now stream the download straight to disk, so peak memory is one 80 KB buffer whatever the installer size.

**Overlapping runs.** The Windows Standard agent had no guard against running twice at once, so two runs could overlap and download the same fourteen packages twice. It now takes a machine-wide lock. Its scheduled task is registered with deliberate settings: overlapping instances ignored, a bounded run time in place of Windows' 72-hour default, battery behaviour chosen for laptops, and a random start delay so a fleet does not contact the server and cache node in the same minute. Both agents now run at below-normal priority and delete each installer as soon as its install attempt ends. An ordinary overlap is logged and skipped quietly. A lock held with no run behind it is recorded as a failure, so it cannot silence an endpoint. A run on a disconnected endpoint is not skipped: it starts, fails and records a failure with a hint about the network, so it cannot be mistaken for a healthy quiet endpoint.

**Agent self-update was failing fleet-wide.** The update-trust certificate was being stored one character per list entry and cut to 32 characters, so agent updates failed closed with "standard-agent manifest KeyId is not trusted by server config". The writers now store the certificate correctly, and the server refuses to send an already-damaged list to endpoints. A damaged trust file is shown as a configuration violation with its remedy. It cannot be repaired in place because characters were lost, so the certificate has to be supplied again. (v26.10.20 adds an offline repair command.)

**Failed WinGet installs were reported as successes.** The exit code of every WinGet run was read as empty and treated as success. A failed install was counted as handled, with no error, no skip and no fallback to a direct upgrade. One endpoint mirrored and verified fourteen installers, installed none and logged nothing. An unreadable exit code is now a failure, and each cached install and direct upgrade logs its outcome. A failed command's output is kept for diagnosis.

**Safer server URL changes and enrolment.** A server-directed change of server URL was saved after checking only for a downgrade from https to http, so one wrong value could strand a whole fleet that could no longer reach the server to be told to come back. The agent now completes a TLS handshake with the new URL first, refuses to move if it cannot, and records the previous URL as last known good. The enrolment package is also refused when the TLS mode claims a publicly trusted certificate but the configured certificate is self-signed or unreadable, since endpoints created from it could never connect. (v26.10.19 adjusts this check for reverse proxies.)

**A redesigned Overview.** Overview is a board of indicator tiles, in a grid that collapses from three columns to two to one according to the space available rather than the window size. Detail opens in a dialog. Dropdowns are one consistent component, toolbars collapse, and an endpoint name opens its detail. A layout fault that forced every table to at least 1200 pixels wide is fixed, so tables fit narrow columns, the endpoint drawer and embedded help pages.

## v26.10.17 - Smoother dialogs, press feedback and toast messages

*18 October 2026*

Dialogs now open and close with a short fade and scale instead of appearing instantly. Three dialogs (the authenticator code prompt, the password reset dialog and the vulnerability detail) were removed from the page before any closing animation could show, and they now close smoothly.

Every button gives a subtle press response when clicked, except disabled buttons. All of these animations are skipped when your system is set to reduce motion.

Toast messages are new: brief notices for one-off actions that used to give no visible confirmation or whose confirmation could scroll out of view. They appear for saving the licensing API key, running the troubleshooter, starting a fleet CSV or PDF download, and applying a static tag in bulk. Status text that belongs in place on a page is unchanged.

The By CVE, By endpoint and Graphs switch on the Vulnerabilities page now slides an indicator between choices. Home's **Deploy agent** quick action opens the guided deployment wizard in place, so you no longer lose your place on Home.

## v26.10.16 - The login page no longer reveals whose fleet this is

*18 October 2026*

**Upgrade for the disclosure fix.** Before this release, the sign-in page showed your organisation's name and customer logo to anyone who could reach the console, without credentials. Every earlier release did this. The sign-in page now shows only the EndpointOps shield, six capabilities and a tagline, with no organisation name and no logo. The organisation name appears only after sign-in. The login message setting was removed, because free text on the sign-in page was a second route to the same disclosure.

**Breaking: one built-in dynamic tag was renamed.** `bitlocker-attention` is now `bitlocker-fail`, because it was longer than the new 15-character tag limit. Dynamic tags are calculated on every request, so the new name applies the moment you deploy. Any agent-update job or Conform policy scope that targets `bitlocker-attention` stops matching. Retarget those to `bitlocker-fail` before you deploy.

**Input limits.** The configuration save now accepts at most 1 MB and checks the size and shape of what it receives. Over-long values are refused with a message instead of being cut short, so the thing you created is never different from the thing you named. Text fields in the Configurator and the search boxes have length limits, and the sign-in form checks credential length before it processes them. A rejected query value now returns a request error instead of a server error, so it no longer looks like the server broke.

**Tags and groups.** Tags are limited to 15 characters and are refused rather than truncated. Tags that already exceed the limit continue to work, and you can still remove any tag. Dynamic tag names are now validated the same way, and existing rules are left alone so an unrelated save is not blocked. The Tags column shows three tags plus a `+N` count whose tooltip lists the rest. Endpoint groups are now chosen from a list of the groups in use, with Create new for a new one. The Conform policy scope uses the same list, so a misspelt group name no longer produces a policy that quietly targets nothing.

**Interface.** The Inter typeface now loads. It was always named in the design but never shipped. It is now bundled with the product and also appears on the sign-in page. Clicking a row on Endpoint Inventory or Retired endpoints opens the endpoint detail panel. Before, the only way in was a View button at the far right of a wide table, which was off screen on narrower displays. Retired endpoints show no lifecycle actions, because their credentials were revoked when they were retired.

**Diagrams.** System Maintenance can export a data-flow diagram and an architecture diagram. They are drawn from your live configuration, so they show your TLS mode, whether client certificates are required, and whether Conform and the proxy tier are running. Each exports as an SVG and as a print-ready page that you can save as a PDF. A new cryptography overview document sets out key sizes and sizing.

## v26.10.15 - The correct Linux Conform broker

*12 October 2026*

One fix to the release process. v26.10.14 shipped the wrong Linux Conform broker binary, and this release ships the right one. No other component changes.

The signing step that builds the Linux broker had never run it. It failed to locate the source folder, skipped the build with a warning and signed a fresh manifest over the previous binary. That manifest matched its own file, so an endpoint saw nothing wrong. A failure to find the folder now stops the release, and the build always uses the Ubuntu environment.

If you are on v26.10.14, nothing needs to change unless you enrol a Linux endpoint. The binary it shipped is a genuine, signed, earlier build of the same broker, and it behaves the same. It is dynamically linked, so it will not start on distributions older than the build machine (glibc 2.39), which includes Ubuntu 22.04, Debian 12 and RHEL 9. The binary in this release is statically linked and has no such limit. Use v26.10.15 for any Linux endpoint.

## v26.10.14 - Conform can install exact signed installers, and the cache node checks the address it connects to

*12 October 2026*

*Correction: the statically linked Linux broker described below did not ship in this release. See v26.10.15, which carries it.*

**Conform packages can be pinned to a signed installer.** A Conform package policy could not install software on an endpoint with no direct internet route, because the broker needed a package source. A policy can now name the exact installer URL, its SHA-256 hash, its type and its version. The agent fetches that file through the LAN cache node. The broker checks it against the hash you signed and installs it. If you did not sign a hash, any staged file is ignored, so existing policies behave as before. If you did, the installer is installed exactly as signed or not at all. A missing or mismatched file is refused and never falls back to a network install. The package catalogue is unchanged and still holds names only. The `winget show` command on any connected Windows machine prints the values you need to sign.

**Cache node address check.** The LAN cache node checked each upstream hostname against internal, link-local and cloud-metadata addresses, then looked the hostname up again when it connected. A DNS answer that changed between the two lookups could slip past the check. The node now connects to the address it approved, and still verifies the certificate against the hostname. It also no longer follows redirects. The endpoint side was fixed in September, and the node now matches it.

**Failed toolkit updates.** If a toolkit update failed partway, such as when the service did not restart, its status stayed at running forever. Nothing retried it and nothing raised an alert. Every failure now records a final status with the failing step. A failed restart says that the files are in place, the service did not start, and where to look.

**CSV exports.** Exports of the Exclusions, Uninstall and Compliance tables could carry a spreadsheet formula from a software name an endpoint reported, and opening the file in a spreadsheet could run it. Values that begin with a formula character now have a leading apostrophe. Plain negative numbers such as `-1` exit codes are left alone so the files still read back correctly.

**Enrolment packages are verifiable.** The Standard installer takes its update-signing settings from a configuration file in the package, which the server cannot sign. Someone who tampered with a package could weaken signed-update enforcement from the first install. The server now records the package's SHA-256 in its log and in a new audit event, and shows it in the console. The package README tells you to check it before you run the installer. The installer also warns if the package's configuration weakened enforcement.

**Retained plaintext copy.** After the one-time encryption migration, the old unencrypted database stays as a safety copy that is owner-only and excluded from backups. The server now says once at each start that the copy exists, with its file name and size. It is not deleted automatically, because on the legacy upgrade path it may be the only copy of the earlier data.

**Release check for brokers.** The release gate now compares both broker binaries against their source, so a stale binary cannot pass because its manifest matches itself.

Also included are Linux Conform support, with the broker, `Package.Ensure` through apt and dnf, and a signed manifest for the binary. Scheduled backups taken in the same second no longer overwrite each other. The `VulnerabilityScanning.KevCatalog` setting is now in all four configuration templates, so turning it off no longer makes the configuration unsavable.

## v26.10.13 - Local accounts can no longer answer the update prompt, and backups no longer overwrite each other

*12 October 2026*

**Update prompt answers are tied to the user.** On Enterprise endpoints, any local standard account could write a well-formed answer to the update prompt. That could use up the postpone allowance or force an update run, without the logged-on user being involved. The request is now accepted only if the file's owner is the user who was prompted. If the owner cannot be established, a choice that leads to patching goes ahead with a warning. A choice that delays patching, such as Postpone or picking a date, is refused. This way a real user's approval is not lost.

**Log entries cannot be forged.** Values from a rejected request were written into the component's own log without cleaning. A value with a line break and a plausible timestamp could make a reader believe an entry the script never wrote. Those values are now sanitised, and removed characters are replaced so you can still see that something was changed.

**Backups in the same second.** Two scheduled backups made in the same second left a single archive, and the backup count kept for retention treated them as one. Both archives are now kept, the second with a numbered suffix that retention still counts. Backups are also created owner-only from the start. Before, an encrypted archive could be readable by other accounts for a moment during writing.

**Safer agent file writes.** The Standard agent and installer now write their JSON files to a temporary file and replace the original in one step. A crash or power loss while saving used to leave a truncated file. The file that matters most is the agent's own configuration, which holds its identity and secret. Permissions set on a live file are kept.

## v26.10.12 - A quieter release process

*12 October 2026*

There is no change to how the product behaves. This release corrects the signing process.

Every signing pass added one blank line to each signed script. Each release therefore changed all 61 signed scripts, whether or not any had really changed, and a real change was hard to spot in the differences. Signing an unchanged script now leaves it identical, so only scripts that changed appear in a release. The one-time clean-up of the accumulated blank lines is why this release touches every signed script. Nothing in them has changed in behaviour.

Copies of scripts inside the development tool's working folders are no longer signed. They are not shipped, and the signatures only left valid-looking stale copies on disk.

v26.10.11 was signed twice, once before and once after its tag was published, so the main branch no longer matched the tagged release. The tagged v26.10.11 is intact and deployable, and the server deploys from the signed tag. This release brings the version number back in line with the bytes on the main branch.

## v26.10.11 - Turning off the vulnerability feed no longer breaks config saves, and Script.Run policies can be submitted again

*12 October 2026*

**Turning off the known-exploited feed could make your config unsavable.** The CISA Known Exploited Vulnerabilities feed is on by default, and the installer's completion message tells you to set `VulnerabilityScanning.KevCatalog.Enabled=false` to turn it off. Following that instruction made the config fail to save in the PowerShell configurator with "Unexpected property is not in the template". The setting is now part of all four config templates, defaulting to on, and an existing config picks it up the next time it is saved. Nothing broke on its own; only the manual path of following the installer's instruction was affected.

**Submitting a Script.Run policy from Core was impossible when step-up was on.** With `Security.RequireStepUpForDestructive` enabled, Core asked for an authenticator code, but the code it requested was tied to an action the server no longer checked, so the server refused the policy however many times you entered the correct code. A Firmware.Update policy sent no code at all, which left the very gap the server-side check was meant to close. Core now asks the server which risk tier a capability belongs to and prompts for step-up for every high-risk capability. If it cannot tell, it prompts, since an unneeded prompt costs one dialog and a skipped one is a dead end.

**One step-up check cannot be switched off, and this is now written down.** Revealing a BitLocker recovery key always requires step-up, whatever the setting above says, because it is the one action that defeats disk encryption on a specific machine. That was already the behaviour; it is now recorded as intentional. Core has no BitLocker escrow page yet, so the key is still revealed through the server routes and offline tool described in the guides.

**Scheduled backups.** While tracing an unrelated test failure, we found that two backups written in the same second would share a file name, so one would overwrite the other and the retention count would see only one. This is unlikely on a daily timer and is not changed in this release.

## v26.10.10 - A redesigned Core console, sealed BitLocker recovery keys, firmware updates and guides that match the product

*11 October 2026*

This release brings a redesigned Core console, escrow of BitLocker recovery keys, hardware inventory, backups that restore onto a new host, and a pass over the documentation so the guides describe screens that exist.

**A new Core layout.** Navigation is grouped into six areas: Command Center, Fleet Inventory, Conform Desired State, Software & Patches, Vulnerabilities & Reports, and System & Maintenance. Every page is still reachable, with less-used pages under a "More" disclosure in each area. Links such as `#tab-deploy` now work, and Ctrl or Cmd+K focuses global search. Home is now a command center with four summary cards (active endpoints, conformance rate, active drift, critical advisories), a fleet conformance table sorted worst first with CSV export, and a severity-ordered action list. Clicking an endpoint opens a slide-out drawer with its identity, Conform policies, installed software, CVE findings and agent logs; destructive actions sit under a "Lifecycle actions" disclosure so they are not under the cursor when you open a row. The drawer shows whether each Conform policy has converged on that endpoint, with the broker's own error text if it failed. The Conform page has a catalogue, a policy inspector showing the trust chain, and a simulator that projects what enabling a policy would change. It still cannot sign anything, because Core holds no signing key.

**Known-exploited vulnerabilities.** Core now ingests CISA's Known Exploited Vulnerabilities catalogue daily, on by default, and flags matching findings. Those findings sort above others by CVE, so a High being exploited ranks above a Critical with no known exploit. Ransomware use is shown as its own badge. If the feed is empty or unreadable, the previous catalogue is kept, and the scanner status distinguishes "nothing here is exploited" from "never ingested". Charts show a CVSS score beside each severity, and the exposure chart counts each endpoint once, by its worst finding.

**BitLocker recovery-key escrow.** Endpoints now seal each recovery password to an escrow public key and send only the ciphertext. Core stores keys it cannot read, so a stolen database, disk or backup yields nothing on its own. Revealing a key requires fresh step-up MFA and the escrow passphrase, and the audit trail records who, when and which protector, never the key. A revealed key is marked for rotation through a signed policy that creates a replacement protector before removing the old one. An offline tool opens escrowed keys with the Core gone. Core has no escrow page yet. Required action: a `BitLocker.Ensure` policy with `State=Encrypted` now refuses to start encrypting a volume that has no recovery-password protector, and agents will not run such a plan while escrow is configured but not usable. If you have such a policy and enable escrow, provision the escrow key first. Sites not using escrow are unaffected. This also fixed a defect where encryption could start with a recovery key that was shown once and never saved.

**Backups restore onto a different host.** Previously a backup restored onto replacement hardware gave a database nobody could open, and troubleshooting called it corruption. The archive now carries a plaintext export that is re-encrypted with the new host's key on first start, after checking every table's row count. A backup whose export fails now stops with an error. Restore a backup onto a host that has never run EndpointOps, and confirm users and endpoints are intact, before relying on it.

**Hardware inventory and firmware.** Optional and off by default on all three agents, inventory covers manufacturer, model, BIOS, CPU, memory, disks, TPM, boot mode and battery, and is sent only when it changes. Serial numbers, asset tags and the SMBIOS UUID sit behind their own switch. TPM state reads Present, Absent or Not reported. The setting for driver updates used to allow unattended BIOS flashing as well, because vendors ship firmware as driver packages. It was off by default, and firmware now has its own separate switch, also off. A new high-risk Conform capability, Firmware.Update, checks preconditions (recovery keys escrowed, AC power with battery above 30%, no pending reboot, matching vendor), suspends BitLocker and runs the vendor's own tool. Target versions must be exact. It has had no live-fire test, so try it on one machine you can physically recover first. Required action: re-issue existing licences, or the capability will never run.

**Documentation.** The guides were reworked to describe the product as it is. A BitLocker walkthrough had pointed at a console page that does not exist, and the prefixed search syntax (such as `service:wazuh`) had not worked since the Dashboard was folded in; typing the value alone works. Guides no longer quote build numbers; the About page shows the running build. Real host names, addresses and a home-directory path were removed from shipped files.

## v26.10.9 - Add widget, Edit widget, New dashboard and Rename dashboard work again

*10 October 2026*

Add widget, Edit widget, New dashboard and Rename dashboard did nothing when clicked on the Graphs tab. When the Dashboard was merged into Core in v26.10.6, the rule that makes their panels visible was left behind, so the panels never appeared. They now open.

The same merge lost six other styling rules, which were quietly degrading the same screens. Chart legends had no layout and their colour keys were invisible. Muted text, empty-state messages and the Graphs toolbar spacing were affected, and the bar chart lost its track and fill. All of these are restored.

## v26.10.8 - The package search has an on-switch, and config saves work again

*10 October 2026*

**The package search can be turned on from the console.** v26.10.7 shipped a search box whose empty message told you to set a config key and a systemd unit, which an administrator in a browser cannot do. The WinGet Apps tab now has a Package catalogue (policy search) panel with a toggle, a Store-results toggle and a Refresh catalogue now button, and the empty message names that tab and button. You can still ignore all of it and type the identifier by hand. Refreshing runs in the background, only one refresh can run at a time, and it needs an administrator session because it makes an outbound download from the Core server.

**Config files saved through Core could no longer be opened in the PowerShell configurator in v26.10.7.** Core wrote the package catalogue setting on its next save, but the four shipped config files did not include it, so the configurator rejected the config. All four now carry it.

**The search box displayed in a narrow sliver**, with hints wrapping at about twenty characters. It now uses the full width.

**Microsoft Store search now works.** Store results appear alongside WinGet results, are cached so a busy search box does not flood Microsoft's service, and are still shown but not selectable. A Store outage shows "no Store results" and does not affect the WinGet half of the search.

## v26.10.7 - Find a package by name, and catch a wrong identifier before it is signed

*10 October 2026*

**Authoring a Package.Ensure policy no longer requires knowing the package identifier.** The Package ID field in Conform > Policies > New policy has a search box: type "ccleaner" and get `Piriform.CCleaner`. It searches a copy of the WinGet community repository's package index, refreshed daily, and is off until `PackageCatalog.Enabled` is set. (Note that v26.10.8 adds an on-screen switch and fixes a config problem in this release.)

**A wrong identifier is now caught before signing.** Previously a mistyped identifier produced a validly signed policy that failed on every endpoint with no indication of the cause, and correcting it meant another signing pass. The wizard now checks the identifier before signing and blocks with the closest matches, with an override for when the catalogue is behind upstream. If the catalogue cannot answer, for example because the feature is off, it does not warn, so valid identifiers are not flagged.

**Installer details stay with the endpoint.** The catalogue holds only an identifier and a display name, never an installer URL or hash. The endpoint still resolves those itself, so a bad catalogue can at worst show a wrong name in the search box.

**Microsoft Store apps are searchable but cannot be picked.** Conform cannot install Store packages device-wide, so results show the reason inline instead of disappearing. Where a product also exists in WinGet, the WinGet entry ranks first.

**Refresh is safe.** Any failed download or unreadable index leaves the previous catalogue in place. Oversized or unparseable archives are refused. WinGet search uses a downloaded index because the community repository has no live search service.

## v26.10.6 - One console for everything: the Dashboard is now part of Core

*10 October 2026*

The separate Dashboard and its second address (port 4432) are gone. Everything it did now lives inside Core, on the same address as the rest of the console: a **Vulnerabilities** page (By CVE, By endpoint, Graphs), a **Reports** page, and twelve extra endpoint columns in Core's existing inventory table. There is no redirect from the old Dashboard address, so update any bookmarks. The installers no longer open a firewall port, print a URL or check port availability for the Dashboard, and you can close the port if you opened it. The `WebServer.DashboardPort` and `Dashboard.Enabled` settings remain in the configuration but are ignored.

Enterprise deployments now have a fleet inventory in Core. Before, Core hid the inventory tab unless the deployment was Standard, so Enterprise administrators were told they had no endpoints even though the server held records for all of them, and the separate Dashboard was their only fleet view. Columns and actions that need an enrolled endpoint, such as tags, group, agent version, queue update, retire and uninstall, are left out in Enterprise mode instead of shown empty.

Core now hides navigation entries your role cannot use. The server still enforces access exactly as before; the menu simply stops offering pages that would be refused. A deployment with authentication turned off sees the same menu as before.

Moving the code also fixed four existing problems. A vulnerability reference with a blank link could appear as a normal advisory link that opened the console itself. Two of the multi-series trend charts would have failed the first time anyone selected them. If browser storage was disabled or blocked, Core could load as a blank page with no explanation. And the column chooser could misbehave on column names built from your compliance product names.

Saved vulnerability dashboard layouts carry over. Saved report definitions do not: they were stored in each browser only, and Core's single filter bar works differently, so recreate any you still need on the new Reports page.

## v26.10.5 - A handful of stalled connections can no longer take the server off the air

*9 October 2026*

A live server returned Cloudflare 504 errors while the process itself was healthy, with low CPU and memory and the service running. Its queue of waiting connections was full, so new connections were being dropped and the port looked dead from outside. A restart cleared it for a couple of minutes and then it filled again.

The cause was in how the server accepted secure connections. It completed each TLS handshake in the single loop that accepts connections, so any client that opened a connection and then never spoke blocked everyone else until it timed out. Eight such connections were enough to make the server unreachable. This was a security issue as well as an availability one, because anyone who could reach the port could do it with no special traffic.

Handshakes now happen on separate worker threads. A stalled client ties up one thread and is dropped after 20 seconds, and the server keeps accepting other connections. The timeout covers only the handshake, so slow but live uploads such as large agent reports are not affected. The waiting-connection queue was also raised from 5 to 128, which suits a server behind a CDN. A failed handshake is now logged as one line. The agent listener that uses client certificates had the same weakness and is fixed by the same change.

This also explains the connection-reset errors that earlier releases only hid from the log: they were an early sign of the same problem.

## v26.10.4 - Updating the Standard agent prompts for your code again, and clearer certificate errors on Windows

*9 October 2026*

**Update Standard agent version** failed with "Step-up re-authentication is required for this action" and never asked for a code. A later piece of console code replaced the working button logic with an older copy from before the extra verification step was added, so the server refused the request and nothing in the page could prompt you. That replacement is removed, and the button asks for your code as intended.

**Certificate problems on Windows endpoints now say what to do.** After a server certificate was replaced, a Windows agent logged only a raw .NET trust error with a stack trace once an hour. It now names the server it could not reach, tells apart a certificate trust failure from the server simply being unreachable, and says the fix is to re-run the installer from a fresh enrolment package, which keeps the endpoint's existing identity. Linux and macOS agents already did this as of v26.10.3.

**Needs attention** on the Core overview counted groups of issues, so it could be higher than the number of enrolled endpoints. It now counts endpoints, shows open issue groups separately, and the inventory filter uses the same rule so the two always agree.

This release also corrected an internal version-bump tool that had changed the line endings of the Windows Standard agent installer and damaged its signature. The release checks caught it and the shipped installer is correctly signed.

## v26.10.3 - Re-running the installer no longer erases a Mac or Linux endpoint, and macOS installs now check themselves

*9 October 2026*

This release came from running the macOS installer start to finish against a live Core server, which turned up defects that reading the code had not. Linux and macOS agents are covered unless noted.

**Re-running the installer on an enrolled Mac destroyed its identity.** The installer replaced the configuration instead of updating it, dropping the agent's identity, secret and client certificate. The endpoint then needed another enrolment token, and at the default of one use per token it went dark while the installer still reported success. Identity is now kept, a token is required only when there is no identity to keep, and `--force-reenroll` is the deliberate way to start over. Linux had a quieter version: it kept the identity but dropped the client certificate, so a re-installed endpoint fell off the client-certificate path until the server issued a new one.

**The installer rewrote the configuration while the agent was still running,** so the running agent wrote its old copy back over the new one and a forced re-enrolment appeared to succeed without changing anything. The installer now stops the agent first.

**An unattended Linux re-install exited with an error and no message.** Installs run from MDM tools or cron on an already-enrolled host now work, or explain why they cannot.

**The macOS installer printed "installed" without checking.** It now waits up to two minutes for the agent to enrol, fails with the cause named if it does not, shows the end of the agent's log, and lists the four most likely causes.

**One Python is now used throughout.** The installer previously could check one Python, install the cryptography package into a second and schedule the agent under a third. It now picks a working interpreter, preferring `/usr/bin/python3`, uses it for everything, and fails before scheduling anything if the cryptography package cannot be loaded.

The macOS agent also had two enrolment faults the Linux agent had: a brand-new install could report itself as a retired endpoint and exit quietly, and a network or certificate error ended in a long traceback. Both now give a short message. Smaller fixes: the configuration file is created private from the start, the manifest age limit applies from the first check-in, and after a server certificate is replaced a fresh enrolment package now wins over the stored certificate.

The Needs attention count was corrected the same way as in v26.10.4. The macOS install path has not yet run on a real Mac for every step, so expect to report anything that behaves differently there.

## v26.10.2 - The Linux install path fixed, successful updates reported correctly, and tray companions signed

*8 October 2026*

The Linux installer was run on a real system, exactly as the README describes, and seven problems were found and fixed.

**A successful self-update was reported to Core as a failure.** Every update installed correctly but then hit an error cleaning up, so the server was told it had failed. Updates on Linux and macOS agents now report success.

**The tray companions had never been signed.** The Linux and macOS agents require a signed manifest for the tray companion, and none had ever been produced, so every Linux and macOS endpoint reported the companion as unavailable on every check-in. The signing tools now cover them and the release check requires them.

**Installers reported success when they had failed.** On Linux, a first run that could not reach the server printed a long traceback and exited with success. It now checks that the endpoint actually enrolled and, if not, exits with an error naming the cause. A refused enrolment, such as a used-up token, was wrongly called a retired endpoint, and network or certificate errors ended in a traceback. Both now give one clear line naming the URL and the likely causes.

**`TrustedUpdateSigningCertificateFiles` sent server file paths to endpoints.** Endpoints read those entries as paths on their own disk, so pointing the setting at the server's certificate left every endpoint with no certificate and refusing every self-update and tray-companion install. The server now sends the certificate content instead, and enrolled fleets benefit without re-enrolling. Private keys are refused and file sizes are limited.

**Conform policies built in Core were rejected when you submitted them.** The timestamps were in a format the server rejects. They are now produced in the accepted form before signing.

**The update-from-git step did not really check the host key.** It tried to remember the git server's key but could not write it anywhere, so it accepted a new key every time. It now stores the key in a private folder and stops if it cannot create it.

macOS received only the self-update fix in this release.

## v26.10.1 - Every shipped file is signed again, and a release check keeps it that way

*7 October 2026*

v26.09.8 shipped with four signed scripts whose signatures did not match their contents. On Windows the agent is launched under a policy that only runs signed scripts, so PowerShell refused to load it. The scheduled task showed `0x1`, the agent never ran and the endpoint never checked in, while the installer still reported success. If you installed or updated Windows endpoints from v26.09.8, update to this release.

The three agent update manifests for Windows, Linux and macOS were also out of date, with the wrong checksum and version. Because signed agent updates are required by default, agent self-update was effectively off on all three platforms.

Signatures were only correct in the moment after a signing pass and were lost by the next edit. A new release check now fails if a signature no longer matches its file, if the signer is not the expected one, if a release script has no signature, or if a manifest does not match the agent beside it. It runs on every push in a warning-only mode and strictly when a release is tagged. Everything in this build, including 17 test scripts that had never been signed, was re-signed, and the installer, broker and signer programs were rebuilt and signed in the right order.

No server, agent or policy behaviour changed.

## v26.09.8 - The Overview page now answers the five questions of a daily operating view

*6 October 2026*

Home was a status board. It is now arranged around five questions in order: is the estate in the state you asked for, is EndpointOps keeping it there, what needs a human, where is enforcement not reaching, and what is the estate made of.

**Estate conformance** leads with the share of endpoints in the state your policy requires, with a Conformant, Watch and Drift breakdown. It uses the same status as the inventory table, so the headline and the table agree. Composition is grouped by each endpoint's actual platform.

**Where enforcement is not reaching** lists the gaps a green percentage hides: stale endpoints, agents not on the current build, a paused rollout, step-up MFA switched off, a disabled Agent API, suppressed packages, compliance rules that are not enabled and unlicensed Conform capabilities.

Anything that cannot be known shows "--" with the reason, never 0. The exclusion and compliance lists are only held once you have opened their pages, so before that the panel says it cannot see them and links to the page that loads them.

The enforcement panel shows real history from the update log: succeeded and failed package actions over the last 7 days and a 14-day chart. An action whose result is not recognised is counted as not succeeded. In Enterprise mode, where Core holds no check-in state, conformance reads "not measured from this console" instead of a misleading 100%.

## v26.09.7 - Appearance: choose a skin, including one that uses colour only for status

*6 October 2026*

A new **Appearance** page under User Experience lets you choose how Core, the sign-in page and the Dashboard look. Two skins ship. **Default** is the interface as it was. **Dead Reckoning** keeps the surrounding interface neutral, with flat panels, thin rules and a grey accent, so green, amber and red appear only where they describe the state of your fleet.

A skin changes appearance only. It cannot hide a page, move a control, change what a button does or change what a status colour means. The choice is stored per browser next to your light or dark setting. If browser storage is blocked, the console falls back to Default. The skin applies before the page draws, so you do not see one skin change into another.

Severity labels and the navigation badge had text colours that were hard to read against the neutral palette in some themes. They now adjust to the theme and meet contrast guidelines, and Critical and High can still be told apart without adding another colour. The skins use fonts already on your computer and load nothing from outside.

No server, agent or policy behaviour changed.

## v26.09.6 - Two fixes for v26.09.5

*28 September 2026*

**A Standard server could become unreachable from its LAN or public domain after a routine restart.** A change in v26.09.5 to restore a localhost-only address after switching from Standard back to Enterprise also fired on ordinary restarts while still in Standard mode. The service kept running and showed no error, which made it look like a stuck "Update from git" rather than a setting problem. The reset now happens only when the deployment has actually moved away from Standard. If you hit this on v26.09.5, update to this release.

**The backup status line on Home could fail with a permission error.** The backup folder is deliberately readable only by root, and the check runs as a less privileged service account. Newer Python versions report that as an error instead of ignoring it, so the check showed "Permission denied" rather than a result. It now passes, since a service account that cannot read a root-only folder is not a sign of a backup problem.

## v26.09.5 - Beta-readiness pass: security and correctness fixes, plus a round of admin-interface improvements

*28 September 2026*

This release closed 48 security and correctness findings and a full review of the admin interface. It adds no major features. Two of the security items are worth calling out. Step-up MFA was missing on both sides of an action, so neither the console prompt nor the server check existed. And a privileged helper could be bypassed by changing a file between the check and its use.

Security headers now cover every response rather than a subset, and a CSP `form-action` gap is closed. IPv4-mapped IPv6 addresses are now unwrapped before the Linux and macOS proxy agents check reserved ranges, which closes a way around that check. A new `Server/Create-RootApproval.py` tool makes it practical to create the root approval that fleet jobs need, which was too awkward to do by hand.

**Needs attention** reflects real state instead of showing "good" in Enterprise mode. It surfaces step-up MFA being off, a stalled rollout, certificate expiry, backup health and enrolment tokens expiring within 24 hours, with a count badge on the sidebar and a Run diagnostics shortcut to the Troubleshooter.

**Proper dialogs replace browser prompts** for step-up codes, password resets and destructive fleet actions. Halting a rollout and retiring or removing an endpoint now require step-up on both the console and server.

**Sign-in shows real lockout information:** a countdown while locked out and an "N attempts left" warning before that, from the server's actual throttle state. There is also a help link, a theme that matches Core, and Copy and Download buttons on the backup-codes screen.

**Active enrolment tokens are listed on Deploy & Enroll with a Revoke action.**

Other changes:

- The Getting started checklist collapses to one line when everything is done, and the three Home tiles show a loading placeholder until their numbers are ready.
- Terms were simplified: "Command Center" -> Overview and "Fleet Triage" -> Fleet. The default inventory has fewer columns, and Suggested action no longer proposes a reinstall for a healthy endpoint.
- Core and the Dashboard link to each other from their top bars.
- Save buttons are labelled distinctly, file paths appear in empty CSV views, Conform lists show "Loading...", and the sidebar shows whether step-up MFA is on.

## v26.09.4 - Set up a Conform policy-signing key without a command line, and a real Conform Signer program

*20 September 2026*

Conform policies are signed offline with your own private key, and until now setting up that key meant running Python commands by hand. The first-run setup of the Conform Signer now offers **Generate a new key for me**, which creates a 4096-bit RSA key and a 10-year self-signed certificate without leaving the window. The **I already have a key** path is still there.

One step stays manual on purpose: the Core server never accepts trust changes over the network, so you register the certificate on the server yourself. This is now a single paste. A **Server registration command** screen has a one-click copy button, and you can open it again from the main window, which is also how you replace a key.

The Conform Signer is now a standalone `EndpointOpsConformSigner.exe`, signed with the same code-signing certificate as the installer and broker. A fault that would have stopped the packaged program from finding its saved settings was fixed before release.

The first-run wizard has an optional Conform signing key step with a download link, and the Conform Policies tab links to the same download and explains how to replace a key. Admins can download the program from Core.

## v26.09.3 - Fixes "Update from git" failing on the new version numbers

*20 September 2026*

On every server running v26.09.1 or later, **Update from git** failed with "Unsupported request schema version: 26.09.1". The version number format changed in v26.09.1, but six checks, in the update helper, the PowerShell user-prompt scripts and both Python Standard agents, still expected the old five-part form and rejected every current version.

They now accept both the new three-part and the old five-part form, so already-queued requests and older tags still work. If your server stopped updating after v26.09.1, update to this release.

## v26.09.2 - Conform policies from a form, and the Licensing Authority certificate included

*20 September 2026*

**Conform policies no longer need hand-written JSON.** The Policies tab has a guided **New policy** wizard with dropdowns, options and text fields in place of the JSON box. Signing is still offline and your private key never reaches Core. A new local companion app, `Server/EndpointOpsConformSigner.py`, now does the signing through a connection limited to the local machine, and asks you to confirm each request in a window. The command-line signer and pasting in a signed policy still work as an Advanced option. See the Conform section of `HOW-TO-GUIDES.md`.

**The Licensing Authority trust certificate is now included.** There is one Licensing Authority, run by the vendor, so its certificate is a known value. It ships with the product and installs on fresh installs and git-pull upgrades, only when no trust file exists, so a private or test Licensing Authority is never overwritten. Before this, activating a licence meant logging in over SSH to both the Core server and the Licensing Authority to build a root-owned trust file by hand.

## v26.09.1 - Conform ships for Windows and macOS, "Configurator" becomes Core, and simpler version numbers

*20 September 2026*

**Version numbers are simpler.** `MAJOR.YY.MM.MINOR.PATCH`, such as `20.26.09.1.2`, becomes `YY.MM.iteration`, such as `26.09.1`: the year, the month and a release counter within that month. Version comparison already worked on number groups, so new versions compare correctly with old ones and no upgrade steps are needed.

**"Configurator" is now Core.** Core is the EndpointOps console, the web interface where you enrol endpoints, monitor them, run vulnerability scans and manage policies. The screens, files and guides use the new name, for example `EndpointOpsCore.html` and `CORE-TROUBLESHOOTING.md`. Internal setting names were left unchanged so existing configurations keep working.

**Conform** is new. It is policy-driven remediation: you write a small desired-state policy, such as "7-Zip must be present", and sign it offline with your own private key. Core passes it to eligible endpoints. A small compiled program on each endpoint, the broker, checks the policy signature itself and also checks a separate execution ticket from a standalone Licensing Authority before it acts. Core alone is never trusted to authorise a change.

The capabilities are `Package.Ensure` (winget on Windows, Homebrew on macOS) and `Script.Run` (PowerShell on Windows, Bash on macOS). Windows also gets `Service.Ensure`, `BitLocker.Ensure` and `SecureBoot.Verify`. The macOS broker is a universal binary. The Intel version was tested end to end on real Mac hardware, including real package installs, removals and scripts. The Apple Silicon version builds and passes code signing checks but has not yet run on real Apple Silicon hardware. See the Conform section of `HOW-TO-GUIDES.md`.

**Licensing.** Core stays free and unlimited. No licence is needed to enrol endpoints, monitor them or run vulnerability scans. Every licence includes a permanent free tier of 5 Conform seats on top of purchased seats, so a zero-seat licence is valid for the free tier alone. Seats go in order of enrolment. A licence is now tied to one Core installation: the first server to use it claims it, a different installation using the same credentials is rejected, and an admin can release it for a legitimate reinstall. A stale Licensing Authority key that would have broken any fresh broker rebuild was also corrected.
