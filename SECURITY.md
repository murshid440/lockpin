# Security

lockpin is a static scanner: it reads config/skill/snapshot files and
hashes them. It never executes scanned code and never uses the network.

Found a way it could leak a secret into a lockfile or miss a drift?
Please open a GitHub issue (or a private security advisory on this repo)
with a minimal reproduction.
