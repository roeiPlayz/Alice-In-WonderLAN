class Session:
	def __init__(self, port, proto):
		self.port = port
		self.proto = proto

	def __hash__(self):
		return hash((self.proto, self.port))

	def __eq__(self, other):
		return (
			self.proto,
			self.port
		) == (
			other.proto,
			other.port
		)

	def __repr__(self):
		return f"Session -> port:{self.port}, protocol:{self.proto}"
