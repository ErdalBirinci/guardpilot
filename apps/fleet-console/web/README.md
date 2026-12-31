# Fleet console web layer

The Fleet console is a static React SPA built into `apps/fleet-console/ui/dist`. The HTTP server that serves it is the Fleet server binary (`fleet/server`), which serves same-origin `/api/*` JSON routes and static files with SPA fallback. No separate Node/web server is used in production.
