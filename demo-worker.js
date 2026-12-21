const summary = { day: 3, open_exposures: 1, overdue: 0, exploited_open: 0, risk: 425 };
const exposures = [{
  deployment_id: 'demo-web', advisory_id: 'demo-1', ecosystem: 'plain',
  package: 'demo-http', version: '1.0.0', via: ['demo-http'], opened_day: 1,
  fix_by: 31, exploited: false, overdue: false, accepted_until: null,
}];

self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));

self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || request.method !== 'GET') return;
  if (url.pathname !== '/summary' && url.pathname !== '/exposures') return;

  // Serve fixed results for the original dashboard's two read-only API calls.
  if (request.headers.get('Authorization') !== 'Bearer demo-ops') {
    event.respondWith(Response.json({ error: { message: 'Use the sample ops token: demo-ops.' } }, { status: 401 }));
    return;
  }
  const ecosystem = url.searchParams.get('ecosystem');
  const response = url.pathname === '/summary' ? summary : {
    exposures: ecosystem ? exposures.filter(row => row.ecosystem === ecosystem) : exposures,
    has_more: false,
  };
  event.respondWith(Response.json(response));
});
