Ideas...

```ruby
class Facl
  attr_reader :acls

  def initialize(acls:)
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
module Facls
  class Nfs4
    attr_reader :type, :flags, :principle, :permissions

    def self.parse(str)
      create_new_nfs4_object_from(str)
    end

    def self.parse_list(str)
      Facl.new acls: str.split("\n").map {|s| parse(s)}
    end

    def self.parse_file(path)
      # make better so properly checks for errors
      parse_list `nfs4_getfacl #{path.to_s}`
    end

    def initialize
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
      # "A::<user>@<domain>::rx"
    end
  end
end
```

```ruby
facl = Facls::Nfs4.parse_file("/path/to/file")
```