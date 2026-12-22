# Recover failed sign-outs

In **Admin → Clients**, a failed sign-out notice means DreamSSO could not
confirm that the app processed a sign-out. The app session may still be active.
Open the client and check **Notification delivery**. The warning counts failed
sign-outs even if the latest delivery succeeded.

1. Check the receiving app for unsupported, invalid or conflicting events.
   For an encoding failure, check the sender. Fix the cause before retrying.
2. Enable the client and save a valid notification endpoint. Re-enabling the
   client or changing the endpoint can retry ordinary delivery failures.
   Sign-outs with a signed rejection or encoding failure still require
   **Resync access**. Restarting the worker or saving an unchanged endpoint
   leaves those failures in place.
3. Select **Resync access**. DreamSSO queues eligible sign-outs with their
   original IDs and queues current access updates. Each failed sign-out gets
   up to three attempts per recovery. Malformed sign-outs missing valid
   user or session IDs stay failed for investigation.
4. Select **Refresh** to check delivery and confirm the session state in the
   app. If the request outcome is uncertain, retry from the same browser tab
   within 24 hours to reuse the recovery request ID.
