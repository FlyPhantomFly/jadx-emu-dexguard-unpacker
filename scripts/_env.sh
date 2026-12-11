# shared paths (sourced by the other scripts)
# jadx finds its directories as dev.dirs does: $XDG_CONFIG_HOME and $XDG_CACHE_HOME when set, else under the JVM's
# user.home, which is an explicit -Duser.home in JAVA_TOOL_OPTIONS or the passwd entry (not $HOME).
JHOME="$(printf '%s' "${JAVA_TOOL_OPTIONS:-}" | sed -n 's/.*-Duser\.home=\([^ ]*\).*/\1/p')"
[ -n "$JHOME" ] || JHOME="$(eval echo "~$(id -un)")"
JCONFIG="${XDG_CONFIG_HOME:-$JHOME/.config}"
JCACHE="${XDG_CACHE_HOME:-$JHOME/.cache}"
EXT="$JCONFIG/jadx/plugins-data/jadx-emu/extensions"
DATA="$JCONFIG/jadx/plugins-data/jadx-emu/data/dexguard-unpacker"
PROPS="$DATA/dexguard-unpacker.properties"
