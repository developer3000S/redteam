# Pentest Swarm AI — the REAL swarm TUI (no webcam, clean capture).
#
# Regenerate with:   vhs docs/demo-tui.tape   →   writes docs/demo-tui.mp4
#
# Runs `pentestswarm demo` (the live replay, NOT --classic): the actual
# full-screen terminal TUI — SWARM banner, phase bar, stigmergic blackboard,
# the agent panel, live graded findings, telemetry — populated exactly as a
# real run drives it, but entirely OFFLINE (no network, no LLM, no API key,
# no Docker). Every vuln shown is a real, known weakness of the bundled app.

Output docs/demo-tui.mp4

Set Shell "zsh"
Set FontFamily "JetBrains Mono"
Set FontSize 18
Set Width 1960
Set Height 1080
Set TypingSpeed 28ms
Set PlaybackSpeed 1.0
Set WindowBar Colorful
Set Margin 44
Set MarginFill "#7F77DD"
Set BorderRadius 14
Set LineHeight 1.2
Set LetterSpacing 0

Set Theme { "background": "#0B0E14", "foreground": "#E6E9EF", "cursor": "#F5A623", "selection": "#20293a", "black": "#0B0E14", "red": "#ff6b6b", "green": "#3DDC97", "yellow": "#F5A623", "blue": "#7F77DD", "magenta": "#AFA9EC", "cyan": "#57C7FF", "white": "#E6E9EF", "brightBlack": "#5C6577", "brightRed": "#FF8787", "brightGreen": "#5EF0B0", "brightYellow": "#FFC04D", "brightBlue": "#9A92E8", "brightMagenta": "#C9C4F5", "brightCyan": "#7FD8FF", "brightWhite": "#FFFFFF" }

# ---- Put pentestswarm on PATH + pace the replay a touch faster ----
Hide
Type `export PATH="$(pwd)/bin:$PATH"`
Enter
Type `export PENTESTSWARM_DEMO_SPEED=2`
Enter
Type "clear"
Enter
Show

# Launch the real full-screen TUI (offline live replay of a crAPI campaign).
Type "pentestswarm demo --target crapi"
Sleep 600ms
Enter

# Let the TUI boot, then capture it working: recon surface, blackboard,
# agents, and findings streaming in.
Sleep 2s
Sleep 24s
