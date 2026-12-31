// Adaptador para Cloudflare Pages Functions: prévias da prospecção (/v/<nome> e /p/<código>).
import worker from '../../worker/index.js';

export const onRequest = (context) => worker.fetch(context.request, context.env, context);
