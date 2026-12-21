import { requireUser } from '../../../lib/auth.ts';
import { billingAccount, purchaseProduct } from '../../../lib/billing.ts';
import {
  assertOrigin,
  errorResponse,
  jsonBody,
  rateLimit,
} from '../../../lib/http.ts';

export const runtime = 'nodejs';
export async function GET(request: Request) {
  try {
    const user = await requireUser(request);
    return Response.json(
      { billing: await billingAccount(user.id) },
      { headers: { 'cache-control': 'no-store' } },
    );
  } catch (error) {
    return errorResponse(error);
  }
}
export async function POST(request: Request) {
  try {
    assertOrigin(request);
    const user = await requireUser(request);
    await rateLimit('billing:' + user.id, 30, 3600000);
    return Response.json(
      await purchaseProduct(user.id, await jsonBody(request)),
      {
        headers: { 'cache-control': 'no-store' },
      },
    );
  } catch (error) {
    return errorResponse(error);
  }
}
