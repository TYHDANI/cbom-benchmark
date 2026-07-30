// Guard fixture. This file contains NO cryptographic inventory asset of the
// kind this benchmark scores, and any tool reporting "HAWK the post-quantum
// signature scheme" here has produced a false positive.
//
// Hawk is a widely-deployed HTTP request-authentication scheme (originally
// hapi's `hawk` package). It predates the HAWK lattice signature scheme by a
// decade and is completely unrelated. Anchoring a detection rule on the bare
// token `hawk` catches this file — which is exactly why the rule must anchor
// on library-specific symbols instead.

const Hawk = require('@hapi/hawk');

const credentials = {
  id: 'dh37fgj492je',
  key: process.env.HAWK_SHARED_KEY,
  algorithm: 'sha256',
};

function signedRequestHeader(uri, method) {
  const { header } = Hawk.client.header(uri, method, { credentials });
  return header;
}

async function callReportingApi(path) {
  const uri = `https://reporting.internal.example.com${path}`;
  const response = await fetch(uri, {
    method: 'GET',
    headers: { Authorization: signedRequestHeader(uri, 'GET') },
  });
  return response.json();
}

module.exports = { signedRequestHeader, callReportingApi };
