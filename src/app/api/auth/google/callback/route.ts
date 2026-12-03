import { NextResponse } from 'next/server';
import { getDbClient } from '../../../../../lib/db';
import { OAuth2Client } from 'google-auth-library';
import jwt from 'jsonwebtoken';

// Public origin for OAuth redirects. Behind the reverse proxy, req.url's
// origin resolves to the internal server address (localhost:3000), which
// Google rejects (redirect_uri_mismatch). Always use the public domain.
function publicOrigin(): string {
  const domain = process.env.NEXT_PUBLIC_ROOT_DOMAIN || 'favora.pics';
  return `https://${domain}`;
}

export async function GET(req: Request) {
  try {
    const url = new URL(req.url);
    const code = url.searchParams.get('code');
    const error = url.searchParams.get('error');

    if (error) {
      return NextResponse.redirect(`${publicOrigin()}/login?error=Google_Auth_Error`);
    }

    if (!code) {
      return NextResponse.json({ error: 'No authorization code provided' }, { status: 400 });
    }

    const clientId = process.env.NEXT_PUBLIC_GOOGLE_CLIENT_ID || process.env.GOOGLE_CLIENT_ID;
    
    // Attempt to find the real secret. If GOOGLE_CLIENT_ID holds the secret (GOCSPX-...), use it.
    let clientSecret = process.env.GOOGLE_CLIENT_SECRET;
    if (!clientSecret && process.env.GOOGLE_CLIENT_ID?.startsWith('GOCSPX-')) {
       clientSecret = process.env.GOOGLE_CLIENT_ID;
    }

    if (!clientId || !clientSecret) {
       console.error("Missing Google Client ID or Secret in environment variables.");
       return NextResponse.redirect(`${publicOrigin()}/login?error=Server_Configuration_Error`);
    }

    const redirectUri = `${publicOrigin()}/api/auth/google/callback`;

    const oAuth2Client = new OAuth2Client(
      clientId,
      clientSecret,
      redirectUri
    );

    const { tokens } = await oAuth2Client.getToken(code);
    
    if (!tokens.id_token) {
       throw new Error("No ID token returned from Google");
    }

    const ticket = await oAuth2Client.verifyIdToken({
      idToken: tokens.id_token,
      audience: clientId,
    });
    
    const payload = ticket.getPayload();
    if (!payload || !payload.email) {
      throw new Error("Invalid token payload");
    }

    const email = payload.email;
    const full_name = payload.name || 'Google User';

    const dbClient = getDbClient();
    const existing = await dbClient.execute({
      sql: 'SELECT id, is_verified FROM pg_users WHERE email = ? LIMIT 1',
      args: [email]
    });

    if (existing.rows.length > 0) {
      // User exists - Login
      const userId = existing.rows[0].id as string;
      
      // Auto verify if not verified
      if (!existing.rows[0].is_verified) {
        await dbClient.execute({
           sql: 'UPDATE pg_users SET is_verified = 1 WHERE id = ?',
           args: [userId]
        });
      }

      const token = jwt.sign(
        { userId, email },
        process.env.JWT_SECRET || 'rfx-super-secret-key-2024',
        { expiresIn: '7d' }
      );

      return NextResponse.redirect(`${publicOrigin()}/auth-success?token=${token}`);
      
    } else {
      // New User - Redirect to Complete Profile
      // Store temp token in URL parameter instead of cookie
      const tempToken = jwt.sign(
        { email, full_name },
        process.env.JWT_SECRET || 'rfx-super-secret-key-2024',
        { expiresIn: '1h' }
      );

      return NextResponse.redirect(`${publicOrigin()}/complete-profile?temp_token=${tempToken}`);
    }

  } catch (e: any) {
    console.error("Google Auth Callback Error:", e);
    const url = new URL(req.url);
    return NextResponse.redirect(`${publicOrigin()}/login?error=Google_Callback_Failed`);
  }
}
