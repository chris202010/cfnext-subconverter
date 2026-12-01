/**
 * CFNext subscription converter endpoint.
 *
 * POST /api/cfnext?token=<CFNEXT_CONVERTER_TOKEN>
 *
 * CFNext POSTs its locally generated subscription body as text/plain.
 * This endpoint accepts Clash YAML bodies only and returns the same
 * proxies with ACL4SSR proxy groups and rules applied.
 */

import { timingSafeEqual } from 'node:crypto';
import { NextRequest, NextResponse } from 'next/server';
import {
  CFNEXT_MAX_BODY_BYTES,
  CfnextConvertError,
  convertCfnextClashYaml,
} from '@/lib/cfnext';

export async function POST(request: NextRequest) {
  if (!isAuthorized(request)) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const contentLength = Number(request.headers.get('content-length') || 0);
  if (contentLength > CFNEXT_MAX_BODY_BYTES) {
    return NextResponse.json({ error: 'Subscription content is too large' }, { status: 413 });
  }

  const body = await request.arrayBuffer();
  if (body.byteLength > CFNEXT_MAX_BODY_BYTES) {
    return NextResponse.json({ error: 'Subscription content is too large' }, { status: 413 });
  }

  const content = new TextDecoder().decode(body);

  try {
    const output = await convertCfnextClashYaml(content);
    return new NextResponse(output, {
      status: 200,
      headers: {
        'Content-Type': 'text/yaml; charset=utf-8',
        'Cache-Control': 'no-cache, no-store, must-revalidate',
        'profile-update-interval': '24',
      },
    });
  } catch (error) {
    if (error instanceof CfnextConvertError) {
      return NextResponse.json({ error: error.message }, { status: error.status });
    }

    console.error('CFNext conversion error:', error);
    return NextResponse.json({ error: 'Conversion failed' }, { status: 500 });
  }
}

function isAuthorized(request: NextRequest): boolean {
  const expected = process.env.CFNEXT_CONVERTER_TOKEN;
  if (!expected) return true;

  const actual = request.nextUrl.searchParams.get('token') || '';
  const actualBuffer = Buffer.from(actual);
  const expectedBuffer = Buffer.from(expected);

  return actualBuffer.length === expectedBuffer.length && timingSafeEqual(actualBuffer, expectedBuffer);
}
