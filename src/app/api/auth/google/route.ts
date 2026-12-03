import { NextResponse } from 'next/server';

// Public origin for OAuth redirects. Behind the reverse proxy, req.url's
// origin resolves to the internal server address (localhost:3000), which
// Google rejects (redirect_uri_mismatch). Always use the public domain.
function publicOrigin(): string {
  const domain = process.env.NEXT_PUBLIC_ROOT_DOMAIN || 'favora.pics';
  return `https://${domain}`;
}

export async function GET(req: Request) {
  const clientId = process.env.NEXT_PUBLIC_GOOGLE_CLIENT_ID || process.env.GOOGLE_CLIENT_ID;
  
  if (!clientId) {
    return NextResponse.json({ error: 'Google Client ID is not configured.' }, { status: 500 });
  }

  // Construct the redirect URI based on the request's origin
  const url = new URL(req.url);
  const redirectUri = `${publicOrigin()}/api/auth/google/callback`;

  // Standard Google OAuth 2.0 URL
  const googleAuthUrl = `https://accounts.google.com/o/oauth2/v2/auth?` + 
    `client_id=${clientId}` +
    `&redirect_uri=${encodeURIComponent(redirectUri)}` +
    `&response_type=code` +
    `&scope=email profile` +
    `&access_type=online` +
    `&prompt=select_account`;

  return NextResponse.redirect(googleAuthUrl);
}
