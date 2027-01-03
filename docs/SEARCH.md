
## 11. Finder (2026-12-10 evening): pages and published content in one search

`mesh/finder.py`, API `POST /api/find {q, kind, n, offset, wait}` and `POST /api/suggest {q}` (the old `/api/search` answers the same). Sources: the page index
and the public cards of the Publish store (a published web site is a card of kind `page`; the kind travels in the signed card as topic `kind:audio` etc.).
Filters `all | page | image | video | audio | file`. Typing: suggestions from titles and words, repair of typos («Showing results for»), prefix match while
typing. Ranking: relevance x (1 + authority + popularity + freshness) x spam factor, at most 6 hits per owner. Republish popularity: signed receipts
for delivered copies, net flow per node (copies delivered minus the one received), weights by how long this node has known the nodes, a crowd of new
receivers counts at most 0.5 per seeder, log damping; tests `tests/test_finder.py` (chain, ring, star of 100 fresh fakes against real spreading).
Published files keep a visible copy in `Documents\BYTE Publish` (Linux `~/BYTE Publish`), `POST /api/shares/folder/open` opens it.

## 12. Crawler (2026-12-12): BYTE Search finds every hosted site by itself

decision of 12.12.2026: «Byte search could scan the whole network like Google ... That way bytes go to everyone who relays data
and to those who host it.» `mesh/crawler.py`, started with the node, `GET /api/status` field `crawler`,
`POST /api/search/crawl` runs it now.
- Nobody registers a site. A hosted site is a Share of kind `page`; its signed card spreads through the whole network
 (`sh_karten`), and every node that can serve a site completely names it in its signed offer (`host`: `rate`,
 `sites` = id prefixes; `node.hosted_sites`). A new site card wakes the crawler (8 s later).
- Each run (every `crawler.every_s`, default 600 s; first after `first_s`, default 60 s) reads every new or changed
 site (card `modified`), at most 40 sites, 12 html pages per site, links followed inside the site only. Unchanged
 sites are not read again (also sites whose pages were all thin or duplicates, so nothing is paid twice); a changed
 card or a new name replaces the old addresses in the index.
- Reading is a normal paid delivery over the BYTE data channel: request kind `site` (`node.site_file`), route type
 `site` in `routes_for` with the host's rate as destination price. Every relay earns its rate, the host earns its
 host rate (cfg `host`: `markup` %, `free`; default 1:1, [`PRICING.md`](PRICING.md)); the crawling node pays. Its own
 sites it reads locally for nothing.
- Pages are indexed under the readable name when a name record points to the site (`https://gartenwelt.byte/about.html`),
 else under the card address. Page services of other nodes (cfg `services`) are read in the same run (`search_network`).
- Tests `tests/test_crawler.py` 3/3 (Searcher -Wi-Fi- Relay -Wi-Fi- Host: card arrives by itself and wakes the crawler,
 both pages read over the relay, a word only on the second page found, relay and host earned, second run reads
 nothing, name record gives `https://gartenwelt.byte/...`). Real 2026-12-12: PC test node found the site a
 phone A test node had just published over the USB cable link, without any registration, 20-25 s after the link:
 2 pages, 2111 B, the host invoiced 2111 (1:1), «wormery» (only on the second page) found on the PC.

## 13. ByteSearch is a service in the network (2026-12-15, 0.56)

decision of 15.12.2026: not built into the app any more. Only a node that runs a search crawls; every browser asks
the selected search (ByteSearch `@bytesearch` from the start, more can be picked: other BYTE searches, DuckDuckGo or Bing through a
gateway) over BYTE and pays the bytes of the answer; a site is found by the crawler or sooner by a submission that pays
1 BYTE per byte of the site. `mesh/search_service.py`, [`SEARCH-SERVICE.md`](SEARCH-SERVICE.md). Sections 11/12 describe the
index and the crawler the search runs.
