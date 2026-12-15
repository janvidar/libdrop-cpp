/*
 * Copyright (C) 2026 Jan Vidar Krey, janvidar@extatic.org
 * See the file "COPYING" for licensing details.
 */

#include <drop/types.h>

#include <string>

/*
 * The specification's decision table.
 *
 * Two things about ADC shape every outcome here. Active mode is signalled by
 * the TCP4/TCP6 feature tokens in the INF SU field, while U4/U6 carry the UDP
 * port for search results, and deployed hubs disagree about which of the two
 * they look at - uhub counts U4/U6 and does not recognise TCP4 at all - so a
 * client has to set them consistently. And there is no way in ADC to say
 * "passive for transfers but reachable for search results": advertising U4/U6
 * is read as a wholesale active-mode claim.
 */

namespace Drop {

namespace {

bool isOpen(const PortResult* result)
{
	return result && result->verdict == Verdict::Open;
}

} // namespace

Decision decide(Family family, Classification classification,
                const PortResult* tcp, const PortResult* udp, uint16_t tcpPort)
{
	Decision d;
	d.family = family;
	d.mode = Mode::Passive;
	if (tcp) d.tcp = tcp->verdict;
	if (udp) d.udp = udp->verdict;

	/*
	 * A private or loopback address observed by a public server means a proxy
	 * or middlebox is rewriting traffic. No verdict from here means anything,
	 * and reporting one sends the user somewhere useless.
	 */
	if (classification == Classification::Private ||
	    classification == Classification::UniqueLocal ||
	    classification == Classification::Loopback ||
	    classification == Classification::LinkLocal)
	{
		d.mode = Mode::Unknown;
		d.reason = "Your traffic reached the server from a private address, so a "
		           "proxy is rewriting it. Who can reach you cannot be measured "
		           "from here.";
		return d;
	}

	/* A probe the server could not perform says nothing about this network. */
	if (tcp && tcp->verdict == Verdict::Error)
	{
		d.mode = Mode::Unknown;
		d.reason = "The server could not run the check. The fault is at the "
		           "server, not with your connection.";
		return d;
	}

	const bool tcpOpen = isOpen(tcp);
	const bool udpOpen = isOpen(udp);

	if (tcpOpen && udpOpen)
	{
		d.mode = Mode::Active;
		d.advertisePort = tcpPort;
		d.reason = "Others can reach you over TCP and UDP. Active mode works.";
	}
	else if (tcpOpen)
	{
		/* Transfers will work; search results over UDP will not arrive. */
		d.mode = Mode::Active;
		d.advertisePort = tcpPort;
		d.reason = "Others can reach you over TCP but not UDP. Transfers work, "
		           "but search results may not arrive.";
		d.remedies.push_back("Forward the UDP port as well as the TCP one.");
	}
	else if (udpOpen)
	{
		/*
		 * ADC cannot express this. Advertising anyway makes remote clients
		 * attempt CTM to a port that never answers, which is worse for
		 * everyone than being honestly passive.
		 */
		d.reason = "Others can reach you over UDP but not TCP. ADC has no way to "
		           "advertise that combination, so passive mode is used.";
		d.remedies.push_back("Forward the TCP port too; UDP alone is not enough.");
	}
	else if (tcp && tcp->verdict == Verdict::Refused)
	{
		d.reason = "The connection reached your network, but nothing was "
		           "listening on the port. The fix is usually on this computer.";
		d.remedies.push_back("Check that the client is listening on that port.");
		d.remedies.push_back("Check that the port forward points at this "
		                     "computer.");
	}
	else if (tcp && tcp->verdict == Verdict::Occupied)
	{
		d.reason = "Something other than this client answered on the port. A "
		           "port forward probably points at another computer.";
		d.remedies.push_back("Check where the port forward points.");
		d.remedies.push_back("Try another port.");
	}
	else if (classification == Classification::CGNAT)
	{
		/* The one case where no amount of router configuration helps. */
		d.reason = "Your provider uses carrier-grade NAT: this address is shared "
		           "with other customers, so nobody can forward connections to you.";
		d.remedies.push_back("Use IPv6 if your provider offers it.");
		d.remedies.push_back("Ask your provider for a public IPv4 address.");
	}
	else if (classification == Classification::Teredo ||
	         classification == Classification::SixToFour)
	{
		d.reason = std::string("Your IPv6 runs through a tunnel (")
		         + toString(classification)
		         + "), and connections from outside do not get through it.";
		d.remedies.push_back("Use native IPv6 if your provider offers it.");
	}
	else
	{
		d.reason = "A firewall or router silently drops connections from outside.";
		d.remedies.push_back("Forward the port on your router, or turn on UPnP there.");
		d.remedies.push_back("Allow incoming connections in this computer's firewall.");
		d.remedies.push_back("Check again afterwards, in case a second router "
		                     "further out still blocks them.");
	}

	return d;
}

void applyNat(Decision& decision, const NatResult& nat)
{
	/*
	 * When the observed address already said a proxy is in the path, every
	 * measurement is suspect. Volunteering NAT advice on top of "reachability
	 * cannot be measured" reads as a contradiction and invites the user to act
	 * on it.
	 */
	if (decision.mode == Mode::Unknown)
		return;

	if (nat.mapping == Behaviour::Blocked)
	{
		decision.note = "Outgoing UDP is blocked, so search results over UDP cannot "
		                "work on this network, whatever is forwarded.";
		return;
	}

	/* A server that could not classify must not be reported as a bad NAT. */
	if (nat.mapping == Behaviour::Unknown)
		return;

	/* Hole punching is moot when inbound already works. */
	if (decision.mode == Mode::Active)
		return;

	if (nat.holePunchLikely())
	{
		decision.note = "Your router's NAT is well behaved, so NAT traversal is "
		                "likely to work with other passive clients.";
		decision.remedies.push_back("Turn on NAT traversal in your client, if it "
		                            "has it.");
	}
	else
	{
		decision.note = std::string("Your NAT uses ") + toString(nat.mapping)
		              + " mapping, so NAT traversal will not work reliably. Only "
		                "a forwarded port is dependable.";
	}
}

std::string combine(const std::vector<Decision>& decisions)
{
	std::vector<Family> active;
	size_t measured = 0;

	for (const Decision& d : decisions)
	{
		if (d.mode == Mode::Active) active.push_back(d.family);
		if (d.mode != Mode::Unknown) measured++;
	}

	if (decisions.empty())
		return "No address family could be tested.";

	if (measured == 0)
	{
		/* "Passive" would assert more than the evidence supports. */
		return "Reachability could not be determined on any address family, so "
		       "no change to your active-mode setting is recommended.";
	}

	const bool both = decisions.size() > 1;

	if (active.empty())
	{
		return "Passive on every address family that could be tested. Other "
		       "clients will not be able to connect to you directly, and "
		       "transfers with other passive users will not work at all.";
	}

	if (active.size() == 1)
	{
		if (active[0] == Family::IPv6)
		{
			if (!both)
				return "Active on IPv6. IPv4 was not tested.";
			/*
			 * Materially better than passive on both, and worth saying so: an
			 * IPv6-active client can connect directly with any other IPv6
			 * client, which is most of what CGNAT would otherwise cost it.
			 */
			return "Active on IPv6, passive on IPv4. This is a good position: "
			       "you can connect directly with any other IPv6 client, which "
			       "is most of what carrier-grade NAT would otherwise cost you.";
		}
		if (!both)
			return "Active on IPv4. IPv6 was not tested.";
		return "Active on IPv4, passive on IPv6.";
	}

	return "Active on both address families.";
}

}
