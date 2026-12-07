# VectoCheck, One Day In: What We Actually Know

## Before we start

This is a grounded story about VectoCheck, a little over a day after it went live. Most stories about new products are too happy. This one tries to say what we have really measured, what we only believe, and what we do not know yet. Where something is a guess, I will say it is a guess.

## What it is, in plain words

VectoCheck is a free connector for your AI. You add it once to Claude, and after that your AI can use it on any project.

Here is what it does. You tell your AI how your app is supposed to behave. For example, a refund over a certain amount needs a person to approve it. Or a customer can never be charged twice. Or a tool that sends an email must ask before it sends.

VectoCheck turns those plain sentences into a checked contract. Then it asks you a handful of simple yes or no questions to make sure it understood you. And then it writes automatic tests that run every time your AI changes your app. Those tests cost nothing to run. They use no AI tokens at all.

There is also a scan mode. You point it at any project. It looks through the code, finds the parts that are shaped like rules, such as prices, limits, who can do what, or game math, and writes you a plain English report. It tells you what it can protect, what it assumed, and what could go wrong. And it ends with a message you can paste into your AI to start fixing things.

That is the whole idea. The connector lives online, it is free, and it keeps nothing. Your own AI subscription pays for the thinking.

## What happened in the first day

The connector went live yesterday. In one day it grew a lot. Many small improvements were merged: a better set of questions, a report your AI files by itself when something goes wrong, an export of tests, and the scan mode. By last night it had twelve tools.

Two things matter more than the list.

First, it found a real bug in a real project. In Rob's own project, Vectobots, there was a rule: tools that only read or look things up should go ahead on their own, and anything that sends, deletes, pays or posts should ask the person first. VectoCheck's checking found that tools with a read-sounding name, but that also send or delete, skipped the approval step. A name like "get access to a link" sounds harmless, but it can share something. That bug was real, and it got fixed. That is a good sign. It is also one bug, in one project. One bug is a story, not a statistic.

Second, we caught ourselves. After building a lot of this around Vectobots, we noticed the tool had quietly started to think in Vectobots terms. Its questions, its examples, and even some of its test files assumed everything was an approval card. That is a real danger. A tool that only works well for the project that built it is not a product. So we did an audit, fixed the places where one project had leaked in, and added a rule: every fix must be restated so it works for everything. Prices, limits, forms, states, games, and agents, not just approvals. That lesson is worth keeping. It will happen again.

## The test that tells us the most

Then Rob asked the right question. Does this actually beat just asking your AI to look for bugs? That is the honest competitor. Most people will not install anything. They will just say to their AI, please check my code.

So we ran a test. Same app, the connected tools approval code in Vectobots. Same AI model on both sides. One side was the plain AI, asked to find bugs. The other side used VectoCheck. Every run started with a fresh mind.

Let me give you the results in the order of how surprising they were.

First, the part that does not flatter VectoCheck. At finding bugs, the plain AI was better. It found the headline bug on its first try in about ninety seconds. VectoCheck took about sixteen minutes to get there. Across three passes, the plain AI found six kinds of problem. VectoCheck found three of them fully, one partly, and missed two. So if you are asking, which one finds more bugs, the answer from this test is the plain AI. We should not claim anything else.

One fair note. The plain AI was not allowed to run code in this test, which weakens it a little. A normal coding AI can run code. That might have narrowed the gap, or it might not. We do not know.

Now the part that does flatter VectoCheck, and this is where the real value showed up.

After the first check, we made five changes to the code, one at a time. These were the kind of careless edits an AI makes when it tidies things up. Remove a check that looked redundant. Simplify a rule. Add belt and braces. Both sides caught all five. But look at the cost. To catch each one, the plain AI had to read and think all over again. That cost about a hundred and sixty thousand tokens each time, and between one and five minutes. The saved VectoCheck tests caught all five at zero tokens, in fifteen to forty eight seconds. And on a harmless change, the tests stayed quiet. No false alarm.

Add it all up for the first check plus five changes. The plain AI used about one point two million tokens. VectoCheck used about a quarter of a million. That is about five times less.

But look closely at where the saving came from. VectoCheck's first run was more expensive than one plain pass. About two hundred thirty five thousand tokens, against about one hundred thirty four thousand. The savings came entirely from the re-checks. So the honest summary is this.

Your AI finds the bugs. VectoCheck keeps fixed bugs fixed, automatically and for free, every time your AI changes your app.

That is a smaller claim than "VectoCheck finds more bugs". But it is a true one, and it is a claim a vibe coder can feel. Anyone who has built with AI knows the pain. You fix one thing, and your AI quietly breaks something else. Then you fix that, and the first thing breaks again. A guard that stands watch for free, between every change, speaks directly to that pain.

## What we do not know

Now the part most stories skip. Here is what this test cannot tell us.

It is one app. One run per side. The numbers say what happened once. They are not a rate. If someone says "five times cheaper", they should add "in one test, on one app".

Nobody real answered the questions. VectoCheck asks you to confirm things in yes or no form. In the test, an AI played the owner and answered one hundred seventy three questions. A real person will not do that. Not one hundred seventy three, not fifty. That is a product problem, and a serious one. If the questions feel like homework, people will quit before they see the benefit.

The mistakes were picked by us. We chose the five regressions, and we chose ones that fit the rule being tested. Other mistakes, in places the contract does not cover, would pass straight through. The tests protect the rules they were given. They do not protect everything else.

The contract is only as good as the answers. VectoCheck's draft contract was written by an AI from the same code, then corrected by the owner's answers. It changed fifty three of its own expectations after the owner said no. That is the process working. But it also means a careless yes makes a weak guard.

And we have not tested the biggest assumption at all. Will a non-technical person set this up on their own and keep using it? We do not know. We have no retention data. We have not watched a single stranger try it. We also do not know yet if it holds up for games, for user interfaces, or for other kinds of projects. We have a benchmark with a mix of unrelated tasks, and it passes nearly all of them. But a benchmark we wrote ourselves is not the same as strangers using it for real.

## What it is not

It is worth saying clearly what VectoCheck does not do, so nobody is misled.

It does not replace a security scan. It does not replace someone looking at your screens to see that they look right. It covers logic. Prices, limits, who can do what, how things move from one state to the next, game math, and what an AI agent is allowed to do on its own.

It only guards the rules it was given. If a rule is not in the contract, nothing watches it.

And it is not magic. The bug in Vectobots was found by a plain AI in ninety seconds. VectoCheck's own value is staying power, not first discovery.

## The market, as we understand it

Who is this for? The people we have in mind are vibe coders and small business owners who build with AI. They care about three things. Does my app work? Will a bug cost me customers? Can I sell it? They do not care about the word referee. They do not care whether code is pretty or whether an AI wrote it. So we should not talk like engineers. The line we landed on is: catch the bugs that cost you customers before your customers do.

Within that crowd, where are people most likely to pay? Our current thinking is two places. First, AI agents that take real actions. Sending emails, deleting records, moving money. A mistake there is expensive and embarrassing. Second, payments and billing. Wrong prices, double charges, refunds that should not have happened. These are the rule-shaped parts of software where a bug costs real money.

On money: the product is free, and it is built to be free. Your own AI subscription pays for the computing, so it costs us almost nothing to serve. There will be no bring your own key portal for now. Later, a thin website on the domain: a landing page, a connect guide, a way to view your report, and case studies. Real revenue, to begin with, is done for you audits, where Rob or the tool looks at someone's project and delivers the report. Team features and a hosted gateway come later. One practical note: the free hosting plan is meant for non-commercial use, so a real commercial launch needs the paid Vercel plan, around twenty dollars a month. Rob has not bought the domain yet.

There is no proof yet that anyone will pay. We only have a reasonable theory about where they might.

## Sharing it with vibe coder communities

Rob has an idea worth taking seriously. Share the free connector in free Skool communities, like Vibe Builders, which has about thirteen hundred members. Present it as a free beta. Allow donations that cover hosting.

That can work. These are exactly the people the product is for. But there are things to do first, and doing them in the wrong order could waste the one good first impression you get.

Check each community's rules about self promotion. Many ban it, or only allow it in a certain place or on a certain day. Ask the owner first if there is any doubt.

Do a privacy check. People will paste their code and their business rules into this. We need to be certain that none of it is stored or logged. Today the connector is built to keep nothing, but we should verify that, and then say it in plain words in the post.

Treat donations as support, not as a way to unlock features. Nobody should feel the tool is held back until they pay.

Have a two minute connect guide, in click by click steps, no terminal. Rob is non technical himself, and that is a gift. If Rob can follow the guide without help, most of the audience can too.

And lead with the case study, with honest numbers. The truthful framing is the strong one. Your AI finds bugs. VectoCheck keeps them fixed for free. Here is one real test, here is what it showed, and here is what it did not show. Communities respect that far more than a big claim. A grounded post is also harder to tear apart in the comments.

## What we are fixing right now

The test showed real problems with the product itself, and some are already addressed. The count of questions was far too high, and the same items were asked over and over. A newer change groups questions and cuts repeats, so a real person sees fewer and clearer ones. The export step could write tests into the wrong folder with no warning. Now it warns you about a wrong folder. And a label now says how much of the project the contract actually covers, so nobody thinks it covers everything.

Some language gaps remain. Some things are awkward to say in the contract, like picking the first item from a list, adding up a list, rounding money the usual way, or working with dates. Those are likely to matter for billing, so they matter for the market we want to serve.

## The plan to get to something worth sharing

Here is a staged plan. The goal is a promise you can honestly keep, and a first impression that holds up. I would keep the compute small at every step.

Stage one is breadth. Run VectoCheck on three more projects of different kinds. One with money, like a checkout or a billing flow. One with an AI agent that takes actions. One small game or a form based app. Same method as the Vectobots test, just smaller. The question is simple. Does the guard still work when the project is not Vectobots? If it does not, we have learned something important before any stranger sees it.

Stage two is the human test. Find a few real people, ideally non technical. Watch them connect it and answer the questions, without helping them. Count how many questions they get, how long it takes, and where they stop. The target is simple. Fewer than about ten questions for a first project, done in under fifteen minutes, with the person feeling they understood each one. This stage matters more than any other. It tests the part we know least about.

Stage three is trust. Do the privacy check and write down, in plain language, what is and is not kept. Write the two minute connect guide. Check the community rules. Prepare the post, with the honest case study first.

Stage four is the quiet launch. Share it in one community only, as a free beta. Watch what happens. How many people connect it? How many finish? How many come back a second time? Read every report your AI files back. That feedback loop already exists, and it is one of the best things we built.

Before we call it ready, here are suggested bars. The tool works on at least three projects of different kinds. At least three real people have got through it without help. The question burden is low. Nothing a user pastes is stored. And we have at least one more real caught bug, in someone else's project, that we can describe. If we cannot hit those, we are not ready, and that is fine. It is better to know.

## Where this leaves us

After one day, here is what we honestly have. A working free connector. One real bug found and fixed. One fair test that says VectoCheck does not find more bugs than a plain AI, but keeps fixed bugs fixed, about five times cheaper after the first run. A sharper, smaller, truer promise. And a clear list of what we do not know.

The promise to a vibe coder is not that VectoCheck is smarter than their AI. It is that it makes their AI forgetful in fewer ways. When you fix a rule, it stays fixed.

That is a promise worth building toward. It is not yet a promise we have earned. The next few weeks of testing with real projects and real people are how we earn it.
