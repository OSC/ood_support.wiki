Ideas...

```ruby
# facl.rb

class FACL
  attr_reader :acls

  def initialize(acls:)
    @acls = acls
  end

  # @example Check if user 'bob' has 'r' access
  #   my_facl.allow?(principle: User.new('bob'), permission: :r)
  #   #=> true
  def allow?(principle:, permission:)
    acls.each do |acl|
      if acl.match(principle: principle, permission: permission)
        # Check if it allow or deny acl (may not be both)
        return true  if acl.allow?
        return false if acl.deny?
      end
    end
    return false # default deny
  end
end
```

```ruby
# facl_entry.rb

class FACLEntry
  def initialize(principle:, permissions:)
    @type = type
    @principle = principle
    @permissions = permissions
  end

  def allow?
    true
  end

  def deny?
    !allow?
  end

  def match(principle:, permission:)
    self.principle == principle && self.permissions.include?(permission.to_sym)
  end

  def to_s
    "#{principle} #{permissions.join}"
  end
end
```

```ruby
# facls/nfs4.rb

module FACLs
  class NFS4 < FACL
    def self.getfacl(file)
      # Handle errors here (e.g., file doesn't exist, ...)
      parse `nfs4_getfacl #{file}`
    end

    def self.parse(acl_list)
      acls = []
      acl_list.split("\n").grep(/^[#{NFS4Entry::VALID_TYPE.join}]:/) do |entry|
        acls << NFS4Entry.parse entry
      end
      new acls: acls, order: :position
    end

    def allow?(principle:, permission:)
      # Check using NFS4 rules
    end
  end

  class NFS4Entry < FACLEntry
    VALID_TYPE = %i[ A U D L ]
    VALID_FLAG = %i[ f d p i S F g ]
    VALID_PERMISSION = %i[ r w a x d D t T n N c C o y ]

    attr_reader :type, :flags, :principle, :permissions

    def self.parse(acl_string)
      # Create new NFS4Entry from string
    end

    def initialize(type:, flags:, **kwargs)
      super(kwargs)
      @type = type
      @flags = flags
    end

    def allow?
      type == :A
    end

    def deny?
      type == :D
    end

    def match(principle:, permission:)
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
facl = OodSupport::FACLs::NFS4.getfacl("/path/to/file")

user = OodSupport::User.new "jnicklas"
facl.allow?(principle: user, permission: :r)
```