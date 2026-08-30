import {
  handleEdgeOneMfaRequest,
  type MfaEventContext
} from "../../src/server/mfa.ts";

export default function onRequest(context: MfaEventContext): Promise<Response> {
  return handleEdgeOneMfaRequest(context);
}
