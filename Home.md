Ideas...

```ruby
class FACL
  attr_reader :acls

  def initialize(acls:, order: :deny_allow)
    @acls = acls
  end

  # @example Check if user 'bob' has rx access
  #   my_facls.permission?(User.new('bob'), :r, :x)
  #   #=> true
  def permission?(principle, *perms)
    access = perms.inject({}) {|h, v| h[v.to_sym] = nil; h} #=> {r: nil, x: nil}
    acls.each do |acl|
      access = acl.check_access(principle, access) #=> {r: nil, x: true}
      return true  if access.all? {|k, v| v == true}
      return false if access.any? {|k, v| v == false}
    end
    false # assume "default-deny"
  end
end
```

```ruby
class FACLEntry
  def self.parse(str)
    # Create new FACLEntry from string
  end

  def initialize(type: :allow, principle:, permissions:)
    @type = type
    @principle = principle
    @permissions = permissions
  end

  def allow?
    type == :allow
  end

  def deny?
    type == :deny
  end

  def to_s
    # Output FACL entry as string
  end
end
```

```ruby
module FACLEntries
  class NFS4Entry < FACLEntry
    attr_reader :type, :flags, :principle, :permissions

    def self.parse(str)
      # Create new NFS4Entry from string
    end

    def initialize(flags:, **kwargs)
      super(kwargs)
      @flags = flags
    end

    def check_access(principle, access)
      access = access.dup
      if principle.is_a?(User)
        # check for user & group principles
        ...
      elsif principle.is_a?(Group)
        return access if !self.flags.include?(:g) || principle != self.principle
        access.each {|k, v| (access[k] = true if self.type == :A) || (access[k] = false if self.type == :D)  if self.permissions.include?(v)}
      else
        raise InvalidArgument, "unknown principle"
      end
      access
    end

    def to_s
      # Example: "A::<user>@<domain>::rx"
    end
  end
end
```

```ruby
facl = Facls::Nfs4.parse_file("/path/to/file")
```