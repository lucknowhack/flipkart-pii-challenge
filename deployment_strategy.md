The Plan: How We'll Use the PII Scrubber



Alright team, here's my idea for getting our new PII redaction tool ready for use.

The main goal is to stop any sensitive customer information from getting out, without making things slow or causing a big problem for our developers.



1\.

Where We'll Place It: The Front Door



The best place to set up our scanner is right at the entrance of our system: the API Gateway or Ingress Layer.





Why there?

Because every request coming into our system or going out to a user has to go through that point. Putting our scanner there means we have one main spot to check everything. It's the easiest way to make sure no other parts of the system are accidentally sending out private information.



2\.

How We'll Set It Up: The "Sidecar" Method



We'll use a "Sidecar" container model.

Imagine giving each of our apps its own personal guard.



This sidecar is a small, separate container that runs right next to the main app.

Its only job is to look at all the data, run our Python script to find and remove PII, and then send the clean data forward.



This method has some big advantages:



It's Quick: Since the sidecar runs locally with the app, there’s almost no delay in the network.





It Scales Well: When an app gets busy and we create more copies, each copy gets its own sidecar.

It automatically scales with the app.



No Code Changes Needed: That’s the best part.

Our developers don’t have to change any code. We can just attach this security layer to any service we want.



We could also add a second layer of protection by running the scanner as a DaemonSet.

That’s like having a cleaner on every server, constantly checking logs before they’re saved.



3\.

Things to Keep in Mind



A few important points on why this setup works:



Speed: The tool is very light.

We're using simple, fast checks that won’t slow things down for our users.



Grows with Us: It’s built to handle our traffic.

As we grow, it grows too.



Cost-Efficient: This setup is lean.

We don’t need a big, expensive server cluster to run it, which keeps costs lower.



The Bottom Line



In short, the data flow will be simple: a request comes in, gets cleaned by the sidecar at the gateway, and then goes to the app.

The response is also cleaned as it leaves.



The result is that every piece of data is wiped of PII before it can be stored in a log or shown on an internal dashboard.

This effectively stops the fraud and compliance issues we were worried about.

