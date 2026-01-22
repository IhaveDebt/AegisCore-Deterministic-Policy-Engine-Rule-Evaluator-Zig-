const std = @import("std");

const RuleResult = enum {
    Allow,
    Deny,
    Abstain,
};

const Rule = struct {
    id: usize,
    priority: i32,
    evaluate: fn (Context) RuleResult,
};

const Context = struct {
    user_role: []const u8,
    resource: []const u8,
    risk_score: u8,
};

const Engine = struct {
    allocator: std.mem.Allocator,
    rules: std.ArrayList(Rule),

    pub fn init(allocator: std.mem.Allocator) Engine {
        return Engine{
            .allocator = allocator,
            .rules = std.ArrayList(Rule).init(allocator),
        };
    }

    pub fn addRule(self: *Engine, rule: Rule) !void {
        try self.rules.append(rule);
    }

    pub fn evaluate(self: *Engine, ctx: Context) RuleResult {
        std.sort.sort(Rule, self.rules.items, {}, compareRules);

        for (self.rules.items) |rule| {
            const result = rule.evaluate(ctx);
            if (result != .Abstain) return result;
        }
        return .Deny;
    }

    fn compareRules(_: void, a: Rule, b: Rule) bool {
        return a.priority > b.priority;
    }
};

fn adminRule(ctx: Context) RuleResult {
    if (std.mem.eql(u8, ctx.user_role, "admin")) {
        return .Allow;
    }
    return .Abstain;
}

fn riskRule(ctx: Context) RuleResult {
    if (ctx.risk_score > 70) {
        return .Deny;
    }
    return .Abstain;
}

fn resourceRule(ctx: Context) RuleResult {
    if (std.mem.eql(u8, ctx.resource, "secure-vault")) {
        return .Deny;
    }
    return .Abstain;
}

pub fn main() !void {
    const allocator = std.heap.page_allocator;

    var engine = Engine.init(allocator);

    try engine.addRule(.{ .id = 1, .priority = 100, .evaluate = adminRule });
    try engine.addRule(.{ .id = 2, .priority = 80, .evaluate = riskRule });
    try engine.addRule(.{ .id = 3, .priority = 50, .evaluate = resourceRule });

    const ctx = Context{
        .user_role = "user",
        .resource = "secure-vault",
        .risk_score = 40,
    };

    const decision = engine.evaluate(ctx);

    std.debug.print("Final decision: {any}\n", .{decision});
}
