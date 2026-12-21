# Publish the Arcus site

From the project root, run `uv run site/build.py` with Go 1.27 installed. This builds the static site in `dist/arcus-mcp/`, the MIT source distribution, standalone skill and four CLI archives. The CLI version identifies a source snapshot. The archives include checksums but have no publisher signature.

Run `python3 site/check.py` after building. Publish **only** the generated directory to the existing static hosting project. For the current Vercel project, run `vercel deploy dist/arcus-mcp --prod` from a linked checkout. A source push does not publish the website. Check the GitHub redirect, verify the published checksums against the local build, then run the packaged CLI's version and configuration commands.

The authenticated SOC embeds its own copy of the landing page. The public build replaces console links with guides and project links. The public host does not proxy the SOC or broker. Update the canonical host in the website, guides and skill together if the domain changes.
